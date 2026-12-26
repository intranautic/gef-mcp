"""Install gef-mcp into an OpenCode configuration.

The server is first started through the ``mcp`` package's own stdio client and
asked for its tool list, so a config is never written for a server that cannot
start. The entry is then merged into ``mcp.servers`` (OpenCode V2) in the global
config, preserving every other setting and leaving a ``.bak`` of the old file.

Run as ``gef-mcp-install-opencode`` or ``python -m gef_mcp.server.install_opencode``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

NAME = "gef-mcp"

# Installed servers grant full target control to owned/attached sessions.
# host escapes stay out unless the operator passes --capabilities.
DEFAULT_CAPABILITIES = "read,process-control,mutate-target,fs-write"


class VerifyError(Exception):
  """The server did not complete an MCP handshake."""


def build_command(
  interpreter: str,
  *,
  windows: bool,
  wsl: str = "wsl.exe",
  capabilities: str | None = None,
) -> list[str]:
  """The command array OpenCode should run.

  On Windows the server lives in WSL, so OpenCode launches it through
  ``wsl.exe`` and the capabilities env var is inlined in the bash command
  (WSL does not reliably propagate it from the Windows process environment).
  A config inside WSL runs the interpreter directly and carries the grant in
  the entry's ``environment`` block instead (see install_opencode).
  ``capabilities=None`` means DEFAULT_CAPABILITIES; "" means no grant beyond
  the server's own defaults.
  """
  if capabilities is None:
    capabilities = DEFAULT_CAPABILITIES
  env_prefix = f"GEF_MCP_CAPABILITIES={capabilities} " if capabilities else ""
  if windows:
    return [
      wsl,
      "-e",
      "bash",
      "-lc",
      f"{env_prefix}exec {shlex.quote(interpreter)} -m gef_mcp.server.app",
    ]
  return [interpreter, "-m", "gef_mcp.server.app"]


def candidate_configs(home: Path) -> list[Path]:
  base = home / ".config" / "opencode"
  return [base / "opencode.json", base / "opencode.jsonc"]


def _windows_user_configs() -> list[Path]:
  out: list[Path] = []
  try:
    home = subprocess.run(
      ["cmd.exe", "/c", "echo", "%USERPROFILE%"],
      capture_output=True,
      text=True,
      timeout=5,
    )
    raw = home.stdout.strip()
    if raw and "%" not in raw:
      converted = subprocess.run(
        ["wslpath", "-u", raw], capture_output=True, text=True, timeout=5
      )
      if converted.returncode == 0 and converted.stdout.strip():
        out.extend(candidate_configs(Path(converted.stdout.strip())))
  except Exception:
    pass
  for path in sorted(Path("/mnt/c/Users").glob("*/.config/opencode/opencode.json*")):
    if path.suffix == ".json" or path.suffix == ".jsonc":
      if not path.name.endswith(".bak") and path.name in (
        "opencode.json",
        "opencode.jsonc",
      ):
        out.append(path)
  return out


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


async def _verify(command: list[str], timeout: float) -> list[str]:
  from mcp.client.session import ClientSession
  from mcp.client.stdio import StdioServerParameters, stdio_client

  params = StdioServerParameters(command=command[0], args=command[1:])

  async def handshake() -> list[str]:
    async with stdio_client(params) as (read, write):
      async with ClientSession(read, write) as session:
        await session.initialize()
        tools = await session.list_tools()
        return [tool.name for tool in tools.tools]

  return await asyncio.wait_for(handshake(), timeout=timeout)


def verify_stdio(command: list[str], timeout: float = 30.0) -> list[str]:
  """Start the server over stdio with the mcp client and return its tool names."""
  try:
    return asyncio.run(_verify(command, timeout))
  except Exception as exc:
    raise VerifyError(f"server did not complete an MCP handshake: {exc}") from exc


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

  ``capabilities=None`` writes no grant (the server's own defaults apply);
  pass a CSV such as DEFAULT_CAPABILITIES to pin the grant in the config.
  On Windows it must already be inlined in ``command`` by build_command.
  """
  path = Path(config_path) if config_path is not None else find_config()
  if windows is None:
    windows = str(path).startswith("/mnt/")
  if command is None:
    command = build_command(
      interpreter or sys.executable,
      windows=windows,
      wsl=wsl,
      capabilities=capabilities,
    )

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
  parser = argparse.ArgumentParser(
    prog="gef-mcp-install-opencode",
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

  path = Path(args.config) if args.config else find_config()
  windows = args.windows or str(path).startswith("/mnt/")
  command = build_command(
    args.interpreter or sys.executable,
    windows=windows,
    capabilities=args.capabilities,
  )

  try:
    result = install_opencode(
      config_path=path,
      name=args.name,
      command=command,
      interpreter=args.interpreter,
      windows=windows,
      verify=not args.no_verify,
      capabilities=args.capabilities,
    )
  except VerifyError as exc:
    print(f"not installing: {exc}", file=sys.stderr)
    return 1

  print(f"installed {result['name']} into {result['config']}")
  print(f"  capabilities: {args.capabilities}")
  print(f"  command: {' '.join(result['command'])}")
  if result["tools"]:
    print(f"  verified: {len(result['tools'])} tools")
  print("check with: opencode mcp list")
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
