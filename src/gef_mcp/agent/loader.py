"""Entry points for loading and serving the agent inside GDB.

Standard library only. Nothing here modifies GEF: the command registered is a
plain ``gdb.Command``, and no GEF setting is touched.
"""

from __future__ import annotations

import os
import secrets
import signal
import sys
import tempfile
from typing import Any

from gef_mcp.agent.bridge import Bridge, BridgeError
from gef_mcp.agent.events import EventQueue, install as install_events
from gef_mcp.agent.introspect import build_catalog, catalog_version
from gef_mcp.agent.runner import CommandRunner
from gef_mcp.agent.state import snapshot

_gdb: Any = None
_runner: CommandRunner | None = None
_queue: EventQueue | None = None
_registered = False
_events_installed = False


def _find_gef_module() -> Any:
    """Locate GEF.

    A human who loads GEF with ``source gef.py`` gets it executed into
    ``__main__``, so an ``import gef`` can either fail or hand back a second,
    uninitialised module. The registry is what matters, so look for it there
    first.
    """
    main = sys.modules.get("__main__")
    if main is not None and getattr(main, "GEF_COMMAND_INSTANCES", None):
        return main

    module = sys.modules.get("gef")
    if module is None:
        try:
            import gef as module  # noqa: PLC0415
        except Exception:
            module = None
    if module is not None and getattr(module, "GEF_COMMAND_INSTANCES", None):
        return module
    return None


def _registry() -> Any:
    module = _find_gef_module()
    if module is None:
        return None
    return getattr(module, "GEF_COMMAND_INSTANCES", None) or None


def register(gdb_mod: Any, gef_mod: Any | None = None) -> None:
    """Register the ``mcp-serve`` command. Starts nothing."""
    global _gdb, _registered
    _gdb = gdb_mod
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
        state = snapshot(_gdb, _find_gef_module())
        if _queue is not None:
            state["executing"] = _queue.executing
        return state
    if method == "introspect":
        registry = _registry()
        if registry is None:
            raise BridgeError("no_gef",
                              "no GEF command registry found; is GEF loaded in this GDB?")
        return {"entries": build_catalog(registry)}
    if method == "catalog_version":
        registry = _registry()
        if registry is None:
            return {"count": 0, "digest": ""}
        return catalog_version(registry)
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
        hello=snapshot(_gdb, _find_gef_module()),
    )
    bridge.start()
    print(f"gef-mcp bridge listening on {path}")
    print(f"token: {tok}")
    return path, tok
