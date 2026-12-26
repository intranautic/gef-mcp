"""MCP server wiring: instructions, tool registration and the stdio entry point."""

from __future__ import annotations

from pathlib import Path

from gef_mcp.server.sessions import SessionManager
from gef_mcp.server.tools.meta import Tools

INSTRUCTIONS = """gef-mcp drives GDB through the bata24/gef extension.

Tools:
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


def default_agent_path() -> Path:
    """Path to the source-able agent shim that ships with this package."""
    return Path(__file__).resolve().parents[2] / "gef_mcp_agent.py"


def build_server(tools: Tools):
    from mcp.server.mcpserver import MCPServer

    server = MCPServer(name="gef-mcp", instructions=INSTRUCTIONS, version="0.1.0")

    @server.tool(name="gef_session_state",
                 description="Session, target, mode and GEF details for a debugging session.")
    def gef_session_state(session: str | None = None) -> dict:
        return tools.session_state(session)

    @server.tool(name="gef_search_commands",
                 description="Search GEF commands by intent; filtered to what can run now.")
    def gef_search_commands(query: str, limit: int = 10, session: str | None = None) -> dict:
        return tools.search_commands(query, limit=limit, session=session)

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

    return server


def main() -> None:
    manager = SessionManager(agent_path=default_agent_path())
    tools = Tools(manager)
    server = build_server(tools)
    try:
        server.run("stdio")
    finally:
        manager.close_all()
