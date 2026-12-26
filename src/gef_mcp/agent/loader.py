"""Entry points for loading and serving the agent inside GDB.

Standard library only. Nothing here modifies GEF: the command registered is a
plain ``gdb.Command``, and no GEF setting is touched.
"""

from __future__ import annotations

import os
import secrets
import signal
import tempfile
from typing import Any

from gef_mcp.agent.bridge import Bridge, BridgeError
from gef_mcp.agent.events import EventQueue, install as install_events
from gef_mcp.agent.introspect import build_catalog
from gef_mcp.agent.runner import CommandRunner
from gef_mcp.agent.state import snapshot

_gdb: Any = None
_gef: Any = None
_runner: CommandRunner | None = None
_queue: EventQueue | None = None
_registered = False
_events_installed = False


def register(gdb_mod: Any, gef_mod: Any | None) -> None:
    """Register the ``mcp-serve`` command. Starts nothing."""
    global _gdb, _gef, _registered
    _gdb, _gef = gdb_mod, gef_mod
    if _registered:
        return

    class McpServe(gdb_mod.Command):
        """Start the gef-mcp bridge on a local socket."""

        def __init__(self) -> None:
            super().__init__("mcp-serve", gdb_mod.COMMAND_USER)

        def invoke(self, arg: str, from_tty: bool) -> None:
            path, token = serve()
            gdb_mod.write("socket: {:s}\ntoken: {:s}\n".format(path, token))

    McpServe()
    _registered = True


def _handler(method: str, params: dict) -> dict:
    if method == "ping":
        return {"pong": True}
    if method == "state":
        return snapshot(_gdb, _gef)
    if method == "introspect":
        commands = getattr(_gef, "GEF_COMMAND_INSTANCES", None) if _gef is not None else None
        return {"entries": build_catalog(commands) if commands else []}
    if method == "command":
        command = params.get("command")
        if not command:
            raise BridgeError("bad_request", "command is required")
        return _runner.run(str(command))
    if method == "events":
        return {"events": _queue.drain() if _queue is not None else []}
    raise BridgeError("unknown_method", f"unknown method: {method}")


def serve(socket_path: str | None = None, token: str | None = None) -> tuple[str, str]:
    """Start the bridge and return ``(socket_path, token)``.

    Cancellation signals this process: that is what interrupts a command GDB is
    blocked in, and it is the only way to reach a hung target.
    """
    global _runner, _queue, _events_installed
    if _gdb is None:
        raise RuntimeError("loader.register() must run before serve()")

    path = socket_path or os.path.join(tempfile.gettempdir(), f"gef-mcp-{os.getpid()}.sock")
    tok = token or secrets.token_hex(16)

    _runner = CommandRunner(lambda cmd: _gdb.execute(cmd, from_tty=False, to_string=True))
    if not _events_installed:
        _queue = EventQueue()
        install_events(_gdb, _queue)
        _events_installed = True

    bridge = Bridge(
        path,
        tok,
        executor=_gdb.post_event,
        handler=_handler,
        on_cancel=lambda: os.kill(os.getpid(), signal.SIGINT),
        hello=snapshot(_gdb, _gef),
    )
    bridge.start()
    print(f"gef-mcp bridge listening on {path}")
    print(f"token: {tok}")
    return path, tok
