"""Run one GDB/GEF command and capture its output. Standard library only."""

from __future__ import annotations

import re
from collections.abc import Callable

_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")

# gdb.execute(to_string=True) raises for many failures but not all: setting a
# breakpoint on an undefined function, or a GEF command hitting err(), prints
# the error and returns normally. Those lines, anchored at line start (so the
# same words inside inspected memory stay data), mark the command failed.
_ERROR_LINE = re.compile(
  r"^\s*(?:"
  r'Function ".*" not defined\.?'
  r"|No symbol .* in current context"
  r"|Cannot access memory at address"
  r"|Cannot insert breakpoint"
  r"|Undefined command:"
  r"|No executable file specified"
  r"|Program not running\.?"
  r"|No frame selected\.?"
  r"|\[!\]\s"
  r")"
)


def strip_ansi(text: str) -> str:
  """Remove ANSI escape sequences, keeping the printable text."""
  return _ANSI.sub("", text)


def error_line_in_output(text: str) -> str | None:
  """First line of output that is a GDB/GEF error, or None."""
  for line in (text or "").splitlines():
    if _ERROR_LINE.search(line):
      return line.strip()
  return None


class CommandRunner:
  """Executes a command through an injected ``execute`` callable.

  In production ``execute`` is ``lambda cmd: gdb.execute(cmd, from_tty=False,
  to_string=True)``. Failures are returned, never raised: a command that GDB
  refuses is an answer, not a bridge crash. A command whose output carries a
  GDB/GEF error line is likewise reported failed, with the output preserved.
  """

  def __init__(self, execute: Callable[[str], str]) -> None:
    self._execute = execute

  def run(self, command: str) -> dict:
    try:
      raw = self._execute(command)
    except KeyboardInterrupt:
      # our own cancel path (loader on_cancel -> SIGINT) lands here while
      # GDB is blocked in the command: the call did not run to completion
      # and must never read as a successful empty result
      return {"ok": False, "output": "", "error": "cancelled", "cancelled": True}
    except Exception as exc:
      return {"ok": False, "output": "", "error": str(exc)}
    output = strip_ansi(raw or "")
    error = error_line_in_output(output)
    if error is not None:
      return {"ok": False, "output": output, "error": error}
    return {"ok": True, "output": output, "error": None}
