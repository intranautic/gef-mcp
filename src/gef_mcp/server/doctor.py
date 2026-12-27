"""``gef-mcp doctor``: diagnostic output proving the install actually works.

Each check reports PASS/WARN/FAIL/SKIP with one line of evidence. FAIL on a
core check (Python, MCP SDK, GDB, agent shim, handshake) exits non-zero.
Missing optional agents are SKIP, a missing managed GEF is WARN (the first
owned session provisions it), and nothing here starts a debug session or
writes configuration.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import shutil
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

_KNOWN_CAPABILITIES = frozenset(
  {"read", "mutate-target", "fs-write", "process-control", "host"}
)


@dataclass(frozen=True)
class Check:
  label: str
  status: str  # PASS | WARN | FAIL | SKIP | UNKNOWN
  detail: str


def _check_python() -> Check:
  version = sys.version_info
  status = "PASS" if version >= (3, 14) else "FAIL"
  return Check(
    "python",
    status,
    f"Python {version.major}.{version.minor}.{version.micro} (gef-mcp requires >=3.14)",
  )


def _check_mcp_sdk() -> Check:
  try:
    import mcp.server.mcpserver  # noqa: F401
  except Exception as exc:  # pragma: no cover - exercised only on broken envs
    return Check("mcp-sdk", "FAIL", f"official MCP SDK not importable: {exc}")
  try:
    version = importlib.metadata.version("mcp")
  except importlib.metadata.PackageNotFoundError:
    version = "unknown"
  return Check(
    "mcp-sdk",
    "PASS",
    f"modelcontextprotocol python-sdk {version} (https://github.com/modelcontextprotocol/python-sdk)",
  )


def _check_gdb() -> Check:
  gdb = shutil.which("gdb")
  if not gdb:
    return Check("gdb", "FAIL", "gdb not found on PATH")
  try:
    proc = subprocess.run(
      [gdb, "--version"], capture_output=True, text=True, timeout=10, check=False
    )
    first = (proc.stdout or proc.stderr).strip().splitlines()
    if proc.returncode != 0:
      return Check("gdb", "FAIL", f"gdb --version exited {proc.returncode} ({gdb})")
    if not first or "gdb" not in first[0].lower():
      return Check("gdb", "UNKNOWN", f"unrecognized gdb --version output ({gdb})")
    detail = first[0] if first else f"at {gdb}"
    proc = subprocess.run(
      [
        gdb,
        "-q",
        "-nx",
        "-batch",
        "-ex",
        (
          'python import json, sys; print("GEF_MCP_PYTHON=" + '
          "json.dumps(list(sys.version_info[:3])))"
        ),
      ],
      capture_output=True,
      text=True,
      timeout=10,
      check=False,
    )
    versions = [
      line.removeprefix("GEF_MCP_PYTHON=")
      for line in proc.stdout.splitlines()
      if line.startswith("GEF_MCP_PYTHON=")
    ]
    if proc.returncode != 0 or not versions:
      return Check(
        "gdb", "FAIL", f"{detail} ({gdb}): embedded Python probe failed; requires >=3.14"
      )
    version = json.loads(versions[-1])
    if (
      not isinstance(version, list)
      or len(version) != 3
      or any(type(part) is not int for part in version)
    ):
      return Check("gdb", "FAIL", f"invalid embedded Python version ({gdb})")
    status = "PASS" if tuple(version) >= (3, 14) else "FAIL"
    return Check(
      "gdb",
      status,
      f"{detail} ({gdb}); embedded Python {'.'.join(map(str, version))} "
      "(requires >=3.14; installing another Python does not change GDB's Python)",
    )
  except Exception as exc:
    return Check("gdb", "FAIL", f"GDB/Python probe failed: {exc}")


def _check_agent_shim() -> Check:
  from gef_mcp.server.app import default_agent_path

  path = default_agent_path()
  if path.exists():
    return Check("agent-shim", "PASS", str(path))
  return Check("agent-shim", "FAIL", f"agent shim not found (expected {path})")


def _gef_home(gef_home: Path | None) -> Path:
  if gef_home is not None:
    return Path(gef_home)
  env = os.environ.get("GEF_MCP_HOME")
  return Path(env) if env else Path.home() / ".local" / "share" / "gef-mcp"


def _check_managed_gef(home: Path) -> Check:
  gef_py = home / "gef" / "gef.py"
  if gef_py.exists():
    return Check("managed-gef", "PASS", f"managed GEF provisioned at {gef_py}")
  return Check(
    "managed-gef",
    "WARN",
    f"no managed GEF under {home} yet; first gef_session_open clones the pinned bata24/gef",
  )


def _check_capabilities() -> Check:
  from gef_mcp.server.app import capabilities_from_env

  caps = capabilities_from_env()
  unknown = sorted(caps - _KNOWN_CAPABILITIES)
  if unknown:
    return Check("capabilities", "FAIL", f"unknown capabilities: {', '.join(unknown)}")
  return Check(
    "capabilities",
    "PASS",
    f"{','.join(sorted(caps))} (from GEF_MCP_CAPABILITIES or the owned-session default)",
  )


def _check_handshake(quick: bool, timeout: float) -> Check:
  if quick:
    return Check("server-handshake", "SKIP", "skipped (--quick)")
  from gef_mcp.server.install import VerifyError, verify_stdio

  try:
    tools = verify_stdio([sys.executable, "-m", "gef_mcp.server.app"], timeout=timeout)
  except VerifyError as exc:
    return Check("server-handshake", "FAIL", str(exc))
  return Check(
    "server-handshake",
    "PASS",
    f"MCP initialize + list_tools over stdio: {len(tools)} tools",
  )


def _registration_entry(spec, path: Path) -> tuple[str, str]:
  """Return registered, disabled, absent, or unknown from a client config."""
  try:
    text = path.read_text(encoding="utf-8")
    is_jsonc = path.suffix.lower() == ".jsonc"
    if is_jsonc:
      # Parse the JSON subset for structure, but do not claim registration
      # until a real JSONC parser can validate client-specific syntax.
      try:
        data = json.loads(text)
      except json.JSONDecodeError:
        return "unknown", "JSONC syntax cannot be validated"
    elif path.suffix == ".toml":
      data = tomllib.loads(text)
    else:
      data = json.loads(text)
  except (OSError, UnicodeError, json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
    return "unknown", f"cannot read or parse configuration ({type(exc).__name__})"

  if spec.kind == "opencode":
    servers = data.get("mcp", {}).get("servers") if isinstance(data, dict) else None
  elif spec.kind == "codex":
    servers = data.get("mcp_servers") if isinstance(data, dict) else None
  elif spec.kind in {"mcpjson", "claude"}:
    servers = data.get("mcpServers") if isinstance(data, dict) else None
  else:
    servers = None
  if not isinstance(servers, dict):
    if spec.kind not in {"opencode", "codex", "mcpjson", "claude"}:
      return "unknown", "unsupported client configuration type"
    return "absent", "configuration has no MCP server map"
  entry = servers.get("gef-mcp")
  if entry is None:
    return "absent", "gef-mcp entry is absent"
  if not isinstance(entry, dict):
    return "unknown", "gef-mcp entry has an unsupported shape"
  if is_jsonc:
    return "unknown", "JSONC registration detected but not validated"
  command = entry.get("command")
  if spec.kind == "opencode" and isinstance(command, list):
    if not command or not all(isinstance(item, str) for item in command):
      return "unknown", "gef-mcp entry has invalid command"
    launch_text = " ".join(command)
    if "gef-mcp" not in launch_text:
      return "unknown", "gef-mcp entry does not launch gef-mcp"
    return "registered", "valid gef-mcp launch entry"
  if entry.get("disabled") is True or entry.get("enabled") is False:
    return "disabled", "gef-mcp entry is disabled"

  args = entry.get("args")
  if not isinstance(command, str) or not command.strip():
    return "unknown", "gef-mcp entry has no valid command"
  if args is not None and not (
    isinstance(args, list) and all(isinstance(item, str) for item in args)
  ):
    return "unknown", "gef-mcp entry has invalid arguments"
  if "gef-mcp" not in command and not any("gef-mcp" in item for item in (args or [])):
    return "unknown", "gef-mcp entry does not launch gef-mcp"
  return "registered", "valid gef-mcp launch entry"


def _agent_installed(spec, home: Path) -> Check:
  from gef_mcp.server import install

  label = f"agent:{spec.name}"
  binary = next((b for b in spec.native_binaries if shutil.which(b)), None)
  present = [p for p in install.all_candidates(spec, home=home) if p.exists()]
  unknown = None
  for path in present:
    state, detail = _registration_entry(spec, path)
    if state == "registered":
      return Check(label, "PASS", f"gef-mcp registered in {path}")
    if path.suffix.lower() == ".jsonc" and state in {"unknown", "absent"} or (
      unknown is None and state != "registered"
    ):
      unknown = (path, state, detail)
  if unknown is not None and unknown[0].suffix.lower() == ".jsonc":
    return Check(label, "UNKNOWN", f"cannot verify {unknown[0]}: JSONC syntax is unsupported")
  if unknown is not None and unknown[1] == "disabled":
    return Check(label, "WARN", f"gef-mcp disabled in {unknown[0]}")
  if unknown is not None and unknown[1] == "unknown":
    return Check(label, "UNKNOWN", f"cannot verify {unknown[0]}: {unknown[2]}")
  if binary or present:
    where = binary or str(present[0])
    return Check(label, "WARN", f"detected ({where}) but gef-mcp is not registered")
  return Check(label, "SKIP", "not detected")


def run_doctor(
  *,
  quick: bool = False,
  timeout: float = 30.0,
  gef_home: Path | None = None,
  home: Path | None = None,
) -> tuple[list[Check], bool]:
  """Run diagnostics; required FAIL/UNKNOWN results make overall status fail."""
  from gef_mcp.server import install

  home = home or Path.home()
  checks = [
    _check_python(),
    _check_mcp_sdk(),
    _check_gdb(),
    _check_agent_shim(),
    _check_managed_gef(_gef_home(gef_home)),
    _check_capabilities(),
    _check_handshake(quick, timeout),
  ]
  for spec in install.AGENTS.values():
    checks.append(_agent_installed(spec, home))
  required = {
    "python",
    "mcp-sdk",
    "gdb",
    "agent-shim",
    "capabilities",
    "server-handshake",
  }
  ok = all(
    check.status not in {"FAIL", "UNKNOWN"}
    for check in checks
    if check.label in required
  )
  return checks, ok


def format_checks(checks: list[Check]) -> str:
  return "\n".join(f"{c.status:4} {c.label}: {c.detail}" for c in checks)


def format_json(checks: list[Check], ok: bool) -> str:
  return json.dumps(
    {
      "schema": 1,
      "status": "OK" if ok else "FAIL",
      "checks": [
        {"label": check.label, "status": check.status, "detail": check.detail}
        for check in checks
      ],
    },
    indent=2,
    sort_keys=True,
  )


def main(argv: list[str] | None = None) -> int:
  parser = argparse.ArgumentParser(
    prog="gef-mcp doctor", description="Diagnose the gef-mcp installation."
  )
  parser.add_argument(
    "--quick", action="store_true", help="skip the MCP handshake check"
  )
  parser.add_argument(
    "--timeout", type=float, default=30.0, help="handshake timeout in seconds"
  )
  parser.add_argument(
    "--json", action="store_true", help="print schema-versioned JSON diagnostics"
  )
  args = parser.parse_args(argv)
  checks, ok = run_doctor(quick=args.quick, timeout=args.timeout)
  if args.json:
    print(format_json(checks, ok))
  else:
    print(format_checks(checks))
    print(f"doctor: {'OK' if ok else 'FAIL'}")
  return 0 if ok else 1


if __name__ == "__main__":
  raise SystemExit(main())
