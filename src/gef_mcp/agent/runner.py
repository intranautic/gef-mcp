"""Run one GDB/GEF command and capture its output. Standard library only."""

from __future__ import annotations

import re
from typing import Callable

_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences, keeping the printable text."""
    return _ANSI.sub("", text)


class CommandRunner:
    """Executes a command through an injected ``execute`` callable.

    In production ``execute`` is ``lambda cmd: gdb.execute(cmd, from_tty=False,
    to_string=True)``. Failures are returned, never raised: a command that GDB
    refuses is an answer, not a bridge crash.
    """

    def __init__(self, execute: Callable[[str], str]) -> None:
        self._execute = execute

    def run(self, command: str) -> dict:
        try:
            raw = self._execute(command)
        except Exception as exc:
            return {"ok": False, "output": "", "error": str(exc)}
        return {"ok": True, "output": strip_ansi(raw or ""), "error": None}
