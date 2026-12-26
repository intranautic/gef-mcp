"""MCP server wiring: instructions, tool registration and the stdio entry point."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

from gef_mcp.server.sessions import SessionManager
from gef_mcp.server.tools.meta import Tools
from gef_mcp.server.trace import Trace, consume_hook_links

INSTRUCTIONS = """gef-mcp drives GDB through the bata24/gef extension for vulnerability
research and exploit development. The human drives you through this client;
take control of the session autonomously within the rules below.

Tools:
- gef_session_open: start an owned GDB session against the managed GEF instance.
- gef_session_attach: attach to an agent a human started with mcp-serve.
- gef_session_list / gef_session_close: see and close sessions.
- gef_session_state: which session, target, mode and GEF you are talking to.
- gef_search_commands: find the right GEF command for an intent. Results are
  split into commands that can run now and unavailable ones with the reason.
- gef_command_detail: schema, example, caveats and preconditions for one command.
- gef_run: run any GEF command by name.
- gdb_run: stock GDB verbs (run/step/break/x/info/...), allowlisted.
- gef_interrupt: cancel a blocked command.

Research workflow - search before you run, GEF has a command for most things
stock GDB does not:
- Recon on a loaded binary: checksec, vmmap, context, disassembly, xrefs,
  got/plt, symbols. These work before the target runs.
- Live target (after run/continue to a stop): registers, backtrace, heap
  chunks/bins/arenas/top, search memory/patterns, canary. Heap commands need
  a running, stopped target - check unavailable[] instead of guessing.
- Kernel/QEMU: kernel commands need a KGDB/QEMU-gdbstub session; in a plain
  userspace session they appear under unavailable with that reason. On a
  fresh kernel session run vmlinux-to-elf-apply then ksymaddr-remote-apply
  first (both fs-write: pass allow_mutation=true) - they resolve kernel
  symbols so later kernel commands report real names instead of NO_SYMBOL.
- Set breakpoints by address or symbol, verify with session state, then
  continue/step. A failed breakpoint must come back ok:false - trust
  status/error over output text. On PIE binaries a file offset is not an
  absolute address: starti first and break at the relocated address (or
  search for GEF's entry-break), and delete any breakpoint GDB says it
  cannot insert - it aborts later resume commands.

Rules:
- Sessions (owned and attached alike) carry the server's capabilities:
  read, process-control, mutate-target and fs-write. host commands
  (shell/python/source escapes) are not granted.
- Non-read commands still need allow_mutation=true on the individual call.
  Reads never do. fs-write output is confined to the artifacts root.
- If a command is unavailable, name the state change that unlocks it
  (run the target, attach a kernel target, load a program).
- Output is capped and paginated; use the returned offsets instead of guessing.
"""


def _repo_agent_path() -> Path:
  """The shim in a source checkout; absent from an installed wheel."""
  return Path(__file__).resolve().parents[2] / "gef_mcp_agent.py"


def default_agent_path() -> Path:
  """Path to the source-able agent shim: repo layout first, installed module next."""
  repo = _repo_agent_path()
  if repo.exists():
    return repo
  spec = importlib.util.find_spec("gef_mcp_agent")
  if spec is not None and spec.origin:
    return Path(spec.origin)
  return repo


def capabilities_from_env() -> frozenset:
  """Capabilities granted to sessions of this server (owned and attached).

  Granted out of band by the operator; the model can never raise them.
  Default is full target control without host escapes (see policy).
  """
  from gef_mcp.server.policy import OWNED_CAPABILITIES_CSV

  raw = os.environ.get("GEF_MCP_CAPABILITIES", OWNED_CAPABILITIES_CSV)
  return frozenset(part.strip() for part in raw.split(",") if part.strip())


def build_server(tools: Tools):
  from mcp.server.mcpserver import MCPServer

  server = MCPServer(name="gef-mcp", instructions=INSTRUCTIONS, version="0.1.0")

  # Every handler funnels through tools.dispatch, so an unexpected exception
  # (a defect in our own code, not a session failure) comes back as the
  # standard teaching envelope instead of the MCP layer's bare
  # "Error executing tool".

  @server.tool(
    name="gef_session_state",
    description="Session, target, mode and GEF details for a debugging session.",
  )
  def gef_session_state(session: str | None = None) -> dict:
    return tools.dispatch("session_state", session=session)

  @server.tool(
    name="gef_session_open",
    description="Start an owned GDB session against the managed GEF instance.",
  )
  def gef_session_open(
    program: str | None = None, args: list[str] | None = None
  ) -> dict:
    return tools.dispatch("session_open", program=program, args=args)

  @server.tool(
    name="gef_session_attach",
    description="Attach to an agent a human started with mcp-serve.",
  )
  def gef_session_attach(socket_path: str, token: str) -> dict:
    return tools.dispatch("session_attach", socket_path, token)

  @server.tool(
    name="gef_session_list", description="List open sessions and which one is current."
  )
  def gef_session_list() -> dict:
    return tools.dispatch("session_list")

  @server.tool(
    name="gef_session_close",
    description="Close a session; owned sessions terminate their GDB.",
  )
  def gef_session_close(session: str | None = None) -> dict:
    return tools.dispatch("session_close", session=session)

  @server.tool(
    name="gef_search_commands",
    description="Search GEF commands by intent; filtered to what can run now.",
  )
  def gef_search_commands(
    query: str, limit: int = 10, offset: int = 0, session: str | None = None
  ) -> dict:
    return tools.dispatch(
      "search_commands", query, limit=limit, offset=offset, session=session
    )

  @server.tool(
    name="gef_command_detail",
    description="Schema, example, caveats and preconditions for one GEF command.",
  )
  def gef_command_detail(name: str, session: str | None = None) -> dict:
    return tools.dispatch("command_detail", name, session=session)

  @server.tool(
    name="gef_run",
    description="Run a GEF command by name. Read-only unless allow_mutation is true.",
  )
  def gef_run(
    command: str,
    allow_mutation: bool = False,
    timeout: float | None = None,
    session: str | None = None,
  ) -> dict:
    return tools.dispatch(
      "gef_run",
      command,
      allow_mutation=allow_mutation,
      timeout=timeout,
      session=session,
    )

  @server.tool(name="gdb_run", description="Run an allowlisted raw GDB command.")
  def gdb_run(
    command: str, allow_mutation: bool = False, session: str | None = None
  ) -> dict:
    return tools.dispatch(
      "gdb_run", command, allow_mutation=allow_mutation, session=session
    )

  @server.tool(
    name="gef_interrupt",
    description="Cancel whatever the session is doing; works while it is blocked.",
  )
  def gef_interrupt(session: str | None = None) -> dict:
    return tools.dispatch("interrupt", session=session)

  return server


def default_home() -> Path:
  """The gef-mcp data home: traces, provisioned GEF, artifacts, hook links."""
  env = os.environ.get("GEF_MCP_HOME")
  return Path(env) if env else Path.home() / ".local" / "share" / "gef-mcp"


def default_artifacts_root() -> Path:
  """Where fs-write output lands when GEF_MCP_ARTIFACTS is not set."""
  return default_home() / "artifacts"


def serve_stdio() -> None:
  """Run the MCP server over stdio (`gef-mcp stdio`)."""
  artifacts = os.environ.get("GEF_MCP_ARTIFACTS") or str(default_artifacts_root())
  try:
    Path(artifacts).mkdir(parents=True, exist_ok=True)
  except OSError:
    pass
  manager = SessionManager(
    agent_path=default_agent_path(), capabilities=capabilities_from_env()
  )
  home = default_home()
  trace = Trace(home=home, agent=os.environ.get("GEF_MCP_AGENT"))
  try:
    consume_hook_links(trace, home)
  except (OSError, ValueError):
    pass  # startup tracing must never take the server down
  tools = Tools(
    manager, artifacts_root=Path(artifacts) if artifacts else None, trace=trace
  )
  server = build_server(tools)
  try:
    server.run("stdio")
  finally:
    trace.close()
    manager.close_all()


def main(argv: list[str] | None = None) -> int:
  """Console entry point. MCP clients launch ``serve_stdio`` directly."""
  from gef_mcp.server.cli import main as cli_main

  return cli_main(argv)


if __name__ == "__main__":
  serve_stdio()
