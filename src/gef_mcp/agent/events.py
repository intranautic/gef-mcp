"""GDB event hooks feeding a bounded queue. Standard library only.

A hook must never break GDB: every callback swallows its own exceptions.
"""

from __future__ import annotations

from collections import deque
from typing import Any, Callable


class EventQueue:
    """Bounded FIFO of JSON-safe event dicts."""

    def __init__(self, maxlen: int = 1000) -> None:
        self._items: deque = deque(maxlen=maxlen)
        self.executing = False

    def push(self, kind: str, data: dict) -> None:
        self._items.append({"kind": kind, "data": data})

    def drain(self) -> list[dict]:
        items = list(self._items)
        self._items.clear()
        return items

    def __len__(self) -> int:
        return len(self._items)


def _safe(fn: Callable[[Any], None]) -> Callable[[Any], None]:
    def wrapper(event: Any) -> None:
        try:
            fn(event)
        except Exception:
            pass
    return wrapper


def install(gdb_mod: Any, queue: EventQueue) -> None:
    """Connect GDB event hooks to the queue; missing hooks are skipped."""
    events = getattr(gdb_mod, "events", None)
    if events is None:
        return

    def on_stop(event: Any) -> None:
        queue.executing = False
        queue.push("stop", {"reason": str(getattr(event, "stop_signal", "") or "")})

    def on_cont(event: Any) -> None:
        queue.executing = True
        queue.push("resume", {})

    def on_exited(event: Any) -> None:
        queue.executing = False
        queue.push("exit", {"code": getattr(event, "exit_code", None)})

    def on_new_objfile(event: Any) -> None:
        objfile = getattr(event, "new_objfile", None)
        queue.push("new_objfile", {"filename": str(getattr(objfile, "filename", "") or "")})

    def on_breakpoint_created(event: Any) -> None:
        bp = getattr(event, "breakpoint", None)
        queue.push("breakpoint", {
            "number": getattr(bp, "number", None),
            "location": str(getattr(bp, "location", "") or ""),
        })

    def on_breakpoint_deleted(event: Any) -> None:
        bp = getattr(event, "breakpoint", None)
        queue.push("breakpoint_deleted", {"number": getattr(bp, "number", None)})

    def on_inferior_created(event: Any) -> None:
        inferior = getattr(event, "inferior", None)
        queue.push("inferior", {"num": getattr(inferior, "num", None)})

    def on_inferior_exit(event: Any) -> None:
        inferior = getattr(event, "inferior", None)
        queue.push("inferior_exit", {"num": getattr(inferior, "num", None)})

    hooks = {
        "stop": on_stop,
        "cont": on_cont,
        "exited": on_exited,
        "new_objfile": on_new_objfile,
        "breakpoint_created": on_breakpoint_created,
        "breakpoint_deleted": on_breakpoint_deleted,
        "inferior_created": on_inferior_created,
        "inferior_exit": on_inferior_exit,
    }
    for name, fn in hooks.items():
        connect = getattr(events, name, None)
        if connect is None:
            continue
        try:
            connect(_safe(fn))
        except Exception:
            continue
