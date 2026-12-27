"""Install gef-mcp into MCP client ("agent") configurations.

One registry describes each supported client: where its global MCP config
lives (Linux home and Windows user profile variants) and how a server entry is
written there. Clients with a native MCP management CLI (Claude Code, Codex)
are delegated to when that binary is available - the pattern FastMCP's
``fastmcp install <client>`` uses - with direct config merging as the
fallback: ``mcp.servers`` for OpenCode, ``mcpServers`` for Claude Code /
Antigravity / Cursor / Gemini CLI, and a ``[mcp_servers.<name>]`` table for
Codex's TOML config.

The server is verified through the ``mcp`` package's own stdio client before
anything is written, so a config is never written for a server that cannot
complete a handshake. Existing settings are preserved; the old file is kept
as ``.bak`` next to it.
"""

from __future__ import annotations

import asyncio
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from gef_mcp.server.policy import OWNED_CAPABILITIES_CSV

NAME = "gef-mcp"
# Installed servers grant full target control to owned/attached sessions.
# host escapes stay out unless the operator passes --capabilities.
DEFAULT_CAPABILITIES = OWNED_CAPABILITIES_CSV


class InstallError(Exception):
  """The install cannot be completed for this agent."""


class VerifyError(Exception):
  """The server did not complete an MCP handshake."""


@dataclass(frozen=True)
class AgentSpec:
  name: str
  kind: str  # opencode | mcpjson | claude | codex
  linux_config: tuple
  windows_config: tuple
  aliases: tuple = ()
  native_binaries: tuple = ()


_CLAUDE_JSON = (".claude.json",)
_CODEX_TOML = (".codex/config.toml",)

AGENTS: dict[str, AgentSpec] = {
  spec.name: spec
  for spec in (
    AgentSpec(
      name="opencode",
      kind="opencode",
      linux_config=(
        ".config/opencode/opencode.json",
        ".config/opencode/opencode.jsonc",
      ),
      windows_config=(
        ".config/opencode/opencode.json",
        ".config/opencode/opencode.jsonc",
      ),
    ),
    AgentSpec(
      name="claude-code",
      kind="claude",
      linux_config=_CLAUDE_JSON,
      windows_config=_CLAUDE_JSON,
      aliases=("claude",),
      native_binaries=("claude",),
    ),
    AgentSpec(
      name="codex",
      kind="codex",
      linux_config=_CODEX_TOML,
      windows_config=_CODEX_TOML,
      native_binaries=("codex",),
    ),
    AgentSpec(
      name="antigravity-cli",
      kind="mcpjson",
      linux_config=(".gemini/config/mcp_config.json",),
      windows_config=(".gemini/config/mcp_config.json",),
      aliases=("antigravity", "agy"),
    ),
    AgentSpec(
      name="cursor",
      kind="mcpjson",
      linux_config=(".cursor/mcp.json",),
      windows_config=(".cursor/mcp.json",),
    ),
    AgentSpec(
      name="gemini-cli",
      kind="mcpjson",
      linux_config=(".gemini/settings.json",),
      windows_config=(".gemini/settings.json",),
      aliases=("gemini",),
    ),
  )
}

ALIASES: dict[str, str] = {
  alias: spec.name for spec in AGENTS.values() for alias in spec.aliases
}


def supported_agents() -> list[str]:
  return list(AGENTS)


def resolve_agent(name: str) -> AgentSpec:
  key = (name or "").strip().lower()
  canonical = ALIASES.get(key, key)
  spec = AGENTS.get(canonical)
  if spec is None:
    raise InstallError(f"unknown agent {name!r}; supported agents: {', '.join(AGENTS)}")
  return spec


# -- launch command ---------------------------------------------------------


def build_launch(
  interpreter: str,
  *,
  windows: bool,
  wsl: str = "wsl.exe",
  capabilities: str | None = None,
  agent: str | None = None,
) -> list[str]:
  """The command tokens an agent config should run for this server.

  On Windows the server lives in WSL, so the client launches it through
  ``wsl.exe`` and the env vars are inlined in the bash command (WSL does not
  reliably propagate them from the Windows process environment). On Linux
  the interpreter runs directly and each config carries them in its own env
  block. ``capabilities=None`` means DEFAULT_CAPABILITIES; "" means no grant
  beyond the server's own defaults. ``agent`` (the resolved spec name) adds
  ``GEF_MCP_AGENT=<agent>`` so the server can tag its session traces; None
  leaves the command untagged.
  """
  if capabilities is None:
    capabilities = DEFAULT_CAPABILITIES
  env_prefix = f"GEF_MCP_CAPABILITIES={capabilities} " if capabilities else ""
  if agent:
    env_prefix += f"GEF_MCP_AGENT={agent} "
  if windows:
    return [
      wsl,
      "-e",
      "bash",
      "-lc",
      f"{env_prefix}exec {shlex.quote(interpreter)} -m gef_mcp.server.app",
    ]
  return [interpreter, "-m", "gef_mcp.server.app"]


# compatibility alias (the OpenCode-only installer used this name)
build_command = build_launch


def _is_wsl() -> bool:
  return "microsoft" in platform.release().lower()


def _is_windows_path(path: str | Path) -> bool:
  # /mnt is also a normal Linux mount point, not evidence of a Windows client.
  return _is_wsl() and re.match(r"^/mnt/[a-zA-Z]/", str(path)) is not None


def _env_dict(
  capabilities: str | None, *, windows: bool, agent: str | None = None
) -> dict:
  if windows:
    return {}  # the grant is inlined in the wsl.exe bash command
  caps = DEFAULT_CAPABILITIES if capabilities is None else capabilities
  env = {"GEF_MCP_CAPABILITIES": caps} if caps else {}
  if agent:
    env["GEF_MCP_AGENT"] = agent
  return env


# -- config discovery ---------------------------------------------------------


def candidate_configs(spec: AgentSpec, home: Path) -> list[Path]:
  return [home / rel for rel in spec.linux_config]


def windows_candidates(spec: AgentSpec) -> list[Path]:
  if not _is_wsl():
    return []
  out: list[Path] = []
  try:
    proc = subprocess.run(
      ["cmd.exe", "/c", "echo", "%USERPROFILE%"],
      capture_output=True,
      text=True,
      timeout=5,
    )
    raw = proc.stdout.strip()
    if raw and "%" not in raw:
      converted = subprocess.run(
        ["wslpath", "-u", raw], capture_output=True, text=True, timeout=5
      )
      if converted.returncode == 0 and converted.stdout.strip():
        base = Path(converted.stdout.strip())
        out.extend(base / rel for rel in spec.windows_config)
  except Exception:
    pass
  for rel in spec.windows_config:
    for path in sorted(Path("/mnt/c/Users").glob(f"*/{rel}")):
      if path.is_file() and path not in out:
        out.append(path)
  return out


def all_candidates(spec: AgentSpec, home: Path | None = None) -> list[Path]:
  """Every plausible global config path for an agent (doctor/detection)."""
  return candidate_configs(spec, home or Path.home()) + windows_candidates(spec)


def find_agent_config(
  spec: AgentSpec,
  explicit: str | Path | None = None,
  home: Path | None = None,
) -> Path:
  if explicit:
    return Path(explicit)
  if spec.name == "opencode":
    from_env = os.environ.get("OPENCODE_CONFIG")
    if from_env:
      return Path(from_env)
  candidates = candidate_configs(spec, home or Path.home())
  for path in candidates:
    if path.exists():
      return path
  for path in windows_candidates(spec):
    if path.exists():
      return path
  return candidates[0]


# -- verification -------------------------------------------------------------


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


# -- config writers -----------------------------------------------------------


def merge_json_config(path: Path, entry: dict, key_path: tuple) -> None:
  """Set ``entry`` at ``key_path`` in a JSON config, preserving everything else."""
  path.parent.mkdir(parents=True, exist_ok=True)
  data: dict = {}
  if path.exists():
    try:
      data = json.loads(path.read_text())
    except (ValueError, OSError) as exc:
      raise InstallError(f"cannot parse existing config {path}: {exc}") from exc
    if not isinstance(data, dict):
      raise InstallError(f"config {path} is not a JSON object")
    shutil.copy2(path, path.with_name(path.name + ".bak"))
  node = data
  for key in key_path[:-1]:
    node = node.setdefault(key, {})
    if not isinstance(node, dict):
      node[key] = {}
      node = node[key]
  node[key_path[-1]] = entry
  path.write_text(json.dumps(data, indent=2) + "\n")


def _toml_block(name: str, launch: list[str], env: dict) -> str:
  lines = [
    f"[mcp_servers.{name}]",
    f"command = {json.dumps(launch[0])}",
    f"args = {json.dumps(list(launch[1:]))}",
  ]
  if env:
    lines.append(f"env = {json.dumps(env)}")
  return "\n".join(lines) + "\n"


def upsert_toml_server(path: Path, name: str, launch: list[str], env: dict) -> None:
  """Insert or replace the ``[mcp_servers.<name>]`` table, preserving the rest."""
  path.parent.mkdir(parents=True, exist_ok=True)
  header = f"[mcp_servers.{name}]"
  block = _toml_block(name, launch, env)
  if not path.exists():
    path.write_text(block)
    return
  shutil.copy2(path, path.with_name(path.name + ".bak"))
  lines = path.read_text().splitlines(keepends=True)
  out: list[str] = []
  i = 0
  replaced = False
  while i < len(lines):
    if lines[i].strip() == header:
      if not replaced:
        out.append(block)
        replaced = True
      i += 1
      while i < len(lines) and not lines[i].lstrip().startswith("["):
        i += 1
      continue
    out.append(lines[i])
    i += 1
  if not replaced:
    if out and not out[-1].endswith("\n"):
      out[-1] += "\n"
    out.append(block)
  path.write_text("".join(out))


# -- per-agent install --------------------------------------------------------


def _native_binary(spec: AgentSpec) -> str | None:
  for binary in spec.native_binaries:
    found = shutil.which(binary)
    if found:
      return found
  return None


def _run_native(argv: list[str]) -> None:
  proc = subprocess.run(argv, capture_output=True, text=True, timeout=60)
  if proc.returncode != 0:
    detail = (proc.stderr or proc.stdout or "").strip().splitlines()
    tail = detail[-1] if detail else f"exit code {proc.returncode}"
    raise InstallError(f"{' '.join(argv[:3])} failed: {tail}")


def _native_argv(
  spec: AgentSpec,
  binary: str,
  name: str,
  launch: list[str],
  caps: str,
  agent: str | None = None,
) -> list[str]:
  env_args: list[str] = []
  if caps:
    env_args.extend(["--env", f"GEF_MCP_CAPABILITIES={caps}"])
  if agent:
    env_args.extend(["--env", f"GEF_MCP_AGENT={agent}"])
  if spec.kind == "claude":
    # --env must not be immediately followed by the server name (Claude
    # would read the name as another KEY=value pair)
    return [
      binary,
      "mcp",
      "add",
      *env_args,
      "--transport",
      "stdio",
      "--scope",
      "user",
      name,
      "--",
      *launch,
    ]
  if spec.kind == "codex":
    return [binary, "mcp", "add", name, *env_args, "--", *launch]
  raise InstallError(f"{spec.name} has no native install command")


def _json_entry(spec: AgentSpec, launch: list[str], env: dict) -> dict:
  if spec.kind == "opencode":
    entry: dict = {"type": "local", "command": list(launch)}
    if env:
      entry["environment"] = dict(env)
    return entry
  entry = {"command": launch[0], "args": list(launch[1:])}
  if spec.kind == "claude":
    entry = {"type": "stdio", **entry}
  if env:
    entry["env"] = dict(env)
  return entry


def _key_path(spec: AgentSpec, name: str) -> tuple:
  if spec.kind == "opencode":
    return ("mcp", "servers", name)
  return ("mcpServers", name)


def install_agent(
  agent: str,
  *,
  name: str = NAME,
  config_path: str | Path | None = None,
  interpreter: str | None = None,
  windows: bool | None = None,
  wsl: str = "wsl.exe",
  capabilities: str | None = None,
  verify: bool = True,
  timeout: float = 30.0,
) -> dict:
  """Verify the server and register it with one MCP client agent."""
  spec = resolve_agent(agent)
  interpreter = interpreter or sys.executable
  caps = DEFAULT_CAPABILITIES if capabilities is None else capabilities

  tools: list[str] = []
  if verify:
    tools = verify_stdio([interpreter, "-m", "gef_mcp.server.app"], timeout=timeout)

  # Native CLI delegation (Claude Code, Codex) when available and the caller
  # has not forced a direct config path.
  binary = None if config_path else _native_binary(spec)
  if binary is not None:
    if windows is None:
      windows = _is_windows_path(binary)
    launch = build_launch(
      interpreter, windows=windows, wsl=wsl, capabilities=caps, agent=spec.name
    )
    _run_native(_native_argv(spec, binary, name, launch, caps, agent=spec.name))
    return {
      "agent": spec.name,
      "name": name,
      "method": "native",
      "config": "~/.claude.json" if spec.kind == "claude" else "~/.codex/config.toml",
      "command": list(launch),
      "tools": tools,
    }

  path = find_agent_config(spec, config_path)
  if windows is None:
    windows = _is_windows_path(path)
  launch = build_launch(
    interpreter, windows=windows, wsl=wsl, capabilities=caps, agent=spec.name
  )
  env = _env_dict(caps, windows=windows, agent=spec.name)

  if spec.kind == "codex":
    upsert_toml_server(path, name, launch, env)
    method = "toml"
  else:
    merge_json_config(path, _json_entry(spec, launch, env), _key_path(spec, name))
    method = "direct"

  return {
    "agent": spec.name,
    "name": name,
    "method": method,
    "config": str(path),
    "command": list(launch),
    "tools": tools,
  }
