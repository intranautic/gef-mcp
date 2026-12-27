"""OpenCode install helper (kept for compatibility).

The supported command is now the unified ``gef-mcp install opencode`` (see
``gef_mcp.server.install`` / ``gef_mcp.server.cli``); there is deliberately no
separate ``gef-mcp-install-opencode`` console command. This module remains
the importable OpenCode-specific surface other code and tests use.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

from gef_mcp.server import install as _install
from gef_mcp.server.install import (
  DEFAULT_CAPABILITIES,
  NAME,
  VerifyError,
  build_launch,
  verify_stdio,
)

build_command = build_launch
__all__ = [
  "DEFAULT_CAPABILITIES",
  "NAME",
  "VerifyError",
  "build_command",
  "candidate_configs",
  "find_config",
  "install_opencode",
  "main",
  "verify_stdio",
]

_SPEC = _install.AGENTS["opencode"]


def candidate_configs(home: Path) -> list[Path]:
  return _install.candidate_configs(_SPEC, home)


def _windows_user_configs() -> list[Path]:
  return _install.windows_candidates(_SPEC)


def find_config(explicit: str | None = None, home: Path | None = None) -> Path:
  if explicit:
    return Path(explicit)
  from_env = os.environ.get("OPENCODE_CONFIG")
  if from_env:
    return Path(from_env)
  candidates = candidate_configs(home or Path.home())
  for path in candidates:
    if path.exists():
      return path
  for path in _windows_user_configs():
    if path.exists():
      return path
  return candidates[0]


def install_opencode(
  config_path: str | Path | None = None,
  *,
  name: str = NAME,
  command: list[str] | None = None,
  interpreter: str | None = None,
  windows: bool | None = None,
  wsl: str = "wsl.exe",
  verify: bool = True,
  timeout: float = 30.0,
  capabilities: str | None = None,
) -> dict:
  """Verify the server and merge it into the OpenCode config.

  With no explicit ``command`` this delegates to the unified installer.
  ``capabilities=None`` writes no grant (the server's own defaults apply);
  pass a CSV such as DEFAULT_CAPABILITIES to pin the grant in the config.
  On Windows it must already be inlined in ``command`` by build_command.
  """
  if command is None:
    return _install.install_agent(
      "opencode",
      name=name,
      config_path=config_path,
      interpreter=interpreter,
      windows=windows,
      wsl=wsl,
      capabilities=capabilities,
      verify=verify,
      timeout=timeout,
    )

  path = Path(config_path) if config_path is not None else find_config()
  if windows is None:
    windows = _install._is_windows_path(path)

  tools: list[str] = []
  if verify:
    local = command
    if windows:
      # verify the underlying server here; wsl.exe is the Windows-side wrapper
      local = [interpreter or sys.executable, "-m", "gef_mcp.server.app"]
    tools = verify_stdio(local, timeout=timeout)

  path.parent.mkdir(parents=True, exist_ok=True)
  data: dict = {}
  if path.exists():
    data = json.loads(path.read_text())
    shutil.copy2(path, path.with_name(path.name + ".bak"))

  data.setdefault("$schema", "https://opencode.ai/config.json")
  mcp = data.setdefault("mcp", {})
  servers = mcp.setdefault("servers", {})
  entry: dict = {"type": "local", "command": list(command)}
  if capabilities and not windows:
    entry["environment"] = {"GEF_MCP_CAPABILITIES": capabilities}
  servers[name] = entry
  path.write_text(json.dumps(data, indent=2) + "\n")

  return {"name": name, "config": str(path), "command": list(command), "tools": tools}


def main(argv: list[str] | None = None) -> int:
  """Legacy module entry point; delegates to ``gef-mcp install opencode``."""
  parser = argparse.ArgumentParser(
    prog="gef-mcp install opencode",
    description="Register gef-mcp as a local MCP server in OpenCode.",
  )
  parser.add_argument("--config", help="OpenCode config file to edit")
  parser.add_argument("--name", default=NAME, help="server name in the config")
  parser.add_argument("--interpreter", help="Python interpreter OpenCode should run")
  parser.add_argument(
    "--windows",
    action="store_true",
    help="wrap the command in wsl.exe (auto-detected from the config path)",
  )
  parser.add_argument(
    "--no-verify", action="store_true", help="skip the MCP handshake check"
  )
  parser.add_argument(
    "--capabilities",
    default=DEFAULT_CAPABILITIES,
    help=f"GEF_MCP_CAPABILITIES for the installed server (default: {DEFAULT_CAPABILITIES}; add host only deliberately)",
  )
  args = parser.parse_args(argv)

  from gef_mcp.server.cli import main as cli_main

  cli_argv = [
    "install",
    "opencode",
    "--name",
    args.name,
    "--capabilities",
    args.capabilities,
  ]
  if args.config:
    cli_argv += ["--config", args.config]
  if args.interpreter:
    cli_argv += ["--interpreter", args.interpreter]
  if args.windows:
    cli_argv.append("--windows")
  if args.no_verify:
    cli_argv.append("--no-verify")
  return cli_main(cli_argv)


if __name__ == "__main__":
  raise SystemExit(main())
