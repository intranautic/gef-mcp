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
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

_KNOWN_CAPABILITIES = frozenset(
  {"read", "mutate-target", "fs-write", "process-control", "host"}
)


@dataclass(frozen=True)
class Check:
  label: str
  status: str  # PASS | WARN | FAIL | SKIP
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
      [gdb, "--version"], capture_output=True, text=True, timeout=10
    )
    first = (proc.stdout or proc.stderr).strip().splitlines()
    detail = first[0] if first else f"at {gdb}"
    return Check("gdb", "PASS", f"{detail} ({gdb})")
  except Exception as exc:
    return Check("gdb", "FAIL", f"gdb --version failed: {exc}")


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


def _agent_installed(spec, home: Path) -> Check:
  from gef_mcp.server import install

  label = f"agent:{spec.name}"
  binary = next((b for b in spec.native_binaries if shutil.which(b)), None)
  present = [p for p in install.all_candidates(spec, home=home) if p.exists()]
  for path in present:
    try:
      text = path.read_text(errors="ignore")
    except OSError:
      continue
    if '"gef-mcp"' in text or "[mcp_servers.gef-mcp]" in text:
      return Check(label, "PASS", f"gef-mcp registered in {path}")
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
  """Run every diagnostic check; returns (checks, ok) with ok = no FAIL."""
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
  ok = all(check.status != "FAIL" for check in checks)
  return checks, ok


def format_checks(checks: list[Check]) -> str:
  return "\n".join(f"{c.status:4} {c.label}: {c.detail}" for c in checks)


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
  args = parser.parse_args(argv)
  checks, ok = run_doctor(quick=args.quick, timeout=args.timeout)
  print(format_checks(checks))
  print(f"doctor: {'OK' if ok else 'FAIL'}")
  return 0 if ok else 1


if __name__ == "__main__":
  raise SystemExit(main())
