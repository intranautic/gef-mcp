"""Command classification, capability gating and audit. Standard library only.

Classification is rule-based: a command's name and syntax are matched against
ordered marker sets. Docstrings are deliberately not used — they are prose and
routinely contain words like "install" or "write", which would misclassify
read-only commands. Every verdict is exposed through the catalog so it can be
audited, and a curated override table can pin individual commands later.
"""

from __future__ import annotations

import re
from typing import Iterable

READ = "read"
MUTATE = "mutate-target"
FS_WRITE = "fs-write"
PROCESS = "process-control"
HOST = "host"


class PolicyError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _word(marker: str) -> re.Pattern:
    """Match a marker as a whole word, treating _ and alphanumerics as word chars."""
    return re.compile(rf"(?<![a-z0-9_]){re.escape(marker)}(?![a-z0-9_])")


_HOST_PATTERNS = [
    _word("shell"),
    _word("install"),
    _word("tmux"),
    # covers --load-v8-gdbinit and any other external gdbinit fetch
    re.compile(r"gdbinit"),
]

_PROCESS_PATTERNS = [
    _word("run"),
    _word("attach"),
    _word("detach"),
    _word("kill"),
    _word("start"),
]

_FS_PATTERNS = [
    _word("dump"),
    _word("save"),
    re.compile(r"(?<![a-z0-9_-])-o(?![a-z0-9_-])"),
    re.compile(r"--output"),
    re.compile(r"output-dir"),
]

_MUTATE_PATTERNS = [
    _word("patch"),
    _word("write"),
    _word("set"),
    _word("mprotect"),
    _word("mmap"),
    _word("munmap"),
    _word("call"),
    _word("insert"),
    _word("hook"),
    _word("hijack"),
    _word("memset"),
    _word("nop"),
    _word("restore"),
    _word("jump"),
]

_ORDERED = (
    (HOST, _HOST_PATTERNS),
    (PROCESS, _PROCESS_PATTERNS),
    (FS_WRITE, _FS_PATTERNS),
    (MUTATE, _MUTATE_PATTERNS),
)


def classify_gef_command(name: str, syntax: str = "", doc: str = "") -> str:
    """Classify a GEF command from its name and syntax.

    ``doc`` is accepted for interface symmetry and intentionally ignored.
    """
    text = f"{name} {syntax}".lower()
    for classification, patterns in _ORDERED:
        if any(pattern.search(text) for pattern in patterns):
            return classification
    return READ


_VERB = re.compile(r"^\s*([a-zA-Z][a-zA-Z-]*)")

GDB_READ_VERBS = frozenset({
    "x", "print", "p", "info", "disassemble", "bt", "backtrace",
    "frame", "thread", "ptype", "list", "display", "whatis",
    # debugger session state is not mutation: breakpoints and frame selection
    "break", "tbreak", "rbreak", "delete", "clear", "enable", "disable",
    "condition", "watch", "up", "down", "select-frame",
})
GDB_PROCESS_VERBS = frozenset({
    "until", "step", "stepi", "next", "nexti", "continue", "run",
    "attach", "detach", "kill", "finish", "advance", "return",
})
GDB_MUTATE_VERBS = frozenset({"call", "jump", "set"})
GDB_HOST_VERBS = frozenset({"python", "shell", "source", "dump", "define", "eval"})

GEF_READ_SUBCOMMANDS = frozenset({
    "help", "status", "version", "arch-list", "avail-comm-list",
    "pyobj-list", "missing", "dump-commands",
})


def classify_gdb_command(command: str) -> str | None:
    """Classify a raw GDB command line; ``None`` means denied as unrecognised."""
    match = _VERB.match(command or "")
    if not match:
        return None
    verb = match.group(1).lower()

    if verb == "gef":
        parts = (command or "").split()
        sub = parts[1].lower() if len(parts) > 1 else ""
        if sub in GEF_READ_SUBCOMMANDS:
            return READ
        if sub == "config":
            return HOST
        return None

    if verb in GDB_READ_VERBS:
        return READ
    if verb in GDB_HOST_VERBS:
        return HOST
    if verb in GDB_MUTATE_VERBS:
        return MUTATE
    if verb in GDB_PROCESS_VERBS:
        return PROCESS
    return None


def check(classification: str, *, granted: Iterable[str], allow_mutation: bool) -> None:
    """Raise ``PolicyError`` unless this call is permitted."""
    capabilities = frozenset(granted)

    if classification == READ:
        return

    if classification in (MUTATE, FS_WRITE, PROCESS):
        if not allow_mutation:
            raise PolicyError(
                classification,
                f"{classification} requires allow_mutation=True on the call",
            )
        if classification not in capabilities:
            raise PolicyError(
                classification,
                f"{classification} requires the {classification} capability on the session",
            )
        return

    if classification == HOST:
        if HOST not in capabilities:
            raise PolicyError(HOST, "host requires the host capability on the session")
        return

    raise PolicyError(classification, f"unrecognised classification: {classification}")


class AuditLog:
    """In-memory record of every non-read call."""

    def __init__(self) -> None:
        self._entries: list[dict] = []

    def record(self, session_id: str, tool: str, arguments: dict, outcome: str) -> None:
        self._entries.append({
            "session": session_id,
            "tool": tool,
            "arguments": arguments,
            "outcome": outcome,
        })

    def entries(self) -> list[dict]:
        return list(self._entries)
