"""MCP server wiring: instructions, tool registration and the stdio entry point."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

from gef_mcp.server.sessions import SessionManager
from gef_mcp.server.tools.meta import Tools

INSTRUCTIONS = """gef-mcp drives GDB through the bata24/gef extension.

Tools:
- gef_session_open: start an owned GDB session against the managed GEF instance.
- gef_session_attach: attach to an agent a human started with mcp-serve.
- gef_session_list / gef_session_close: see and close sessions.
- gef_session_state: which session, target, mode and GEF you are talking to.
- gef_search_commands: find the right GEF command for an intent; results are
  filtered to what can run in the session's current state.
- gef_command_detail: schema, example, caveats and preconditions for one command.
- gef_run: run any GEF command by name.
- gdb_run: raw GDB escape hatch, allowlisted to inspection verbs.

Rules:
- Search before you run. GEF has a command for most things GDB does not.
- Everything is read-only by default. A mutating command needs
  allow_mutation=true on the call; process-control and host commands need a
  session capability that you cannot grant yourself.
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
    """Capabilities granted to sessions this server owns.

    Granted out of band by the operator; the model can never raise them.
    """
    raw = os.environ.get("GEF_MCP_CAPABILITIES", "read")
    return frozenset(part.strip() for part in raw.split(",") if part.strip())


def build_server(tools: Tools):
    from mcp.server.mcpserver import MCPServer

    server = MCPServer(name="gef-mcp", instructions=INSTRUCTIONS, version="0.1.0")

    @server.tool(name="gef_session_state",
                 description="Session, target, mode and GEF details for a debugging session.")
    def gef_session_state(session: str | None = None) -> dict:
        return tools.session_state(session)

    @server.tool(name="gef_session_open",
                 description="Start an owned GDB session against the managed GEF instance.")
    def gef_session_open(program: str | None = None, args: list[str] | None = None) -> dict:
        return tools.session_open(program=program, args=args)

    @server.tool(name="gef_session_attach",
                 description="Attach to an agent a human started with mcp-serve.")
    def gef_session_attach(socket_path: str, token: str) -> dict:
        return tools.session_attach(socket_path, token)

    @server.tool(name="gef_session_list",
                 description="List open sessions and which one is current.")
    def gef_session_list() -> dict:
        return tools.session_list()

    @server.tool(name="gef_session_close",
                 description="Close a session; owned sessions terminate their GDB.")
    def gef_session_close(session: str | None = None) -> dict:
        return tools.session_close(session)

    @server.tool(name="gef_search_commands",
                 description="Search GEF commands by intent; filtered to what can run now.")
    def gef_search_commands(query: str, limit: int = 10, offset: int = 0,
                            session: str | None = None) -> dict:
        return tools.search_commands(query, limit=limit, offset=offset, session=session)

    @server.tool(name="gef_command_detail",
                 description="Schema, example, caveats and preconditions for one GEF command.")
    def gef_command_detail(name: str, session: str | None = None) -> dict:
        return tools.command_detail(name, session=session)

    @server.tool(name="gef_run",
                 description="Run a GEF command by name. Read-only unless allow_mutation is true.")
    def gef_run(command: str, allow_mutation: bool = False, timeout: float | None = None,
                session: str | None = None) -> dict:
        return tools.gef_run(command, allow_mutation=allow_mutation, timeout=timeout,
                             session=session)

    @server.tool(name="gdb_run",
                 description="Run an allowlisted raw GDB command.")
    def gdb_run(command: str, allow_mutation: bool = False, session: str | None = None) -> dict:
        return tools.gdb_run(command, allow_mutation=allow_mutation, session=session)

    @server.tool(name="gef_interrupt",
                 description="Cancel whatever the session is doing; works while it is blocked.")
    def gef_interrupt(session: str | None = None) -> dict:
        return tools.interrupt(session)

    return server


def main() -> None:
    artifacts = os.environ.get("GEF_MCP_ARTIFACTS")
    manager = SessionManager(agent_path=default_agent_path(),
                             capabilities=capabilities_from_env())
    tools = Tools(manager,
                  artifacts_root=Path(artifacts) if artifacts else None)
    server = build_server(tools)
    try:
        server.run("stdio")
    finally:
        manager.close_all()


if __name__ == "__main__":
    main()
