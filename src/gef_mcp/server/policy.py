"""Command classification, capability gating and audit. Standard library only.

Classification is rule-based: a command's name and syntax are matched against
ordered marker sets. Docstrings are deliberately not used — they are prose and
routinely contain words like "install" or "write", which would misclassify
read-only commands. Every verdict is exposed through the catalog so it can be
audited, and a curated override table can pin individual commands later.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Iterable

READ = "read"
MUTATE = "mutate-target"
FS_WRITE = "fs-write"
PROCESS = "process-control"
HOST = "host"

# Capabilities granted to sessions of a server started for vulnerability
# research: the agent must be able to run/step a target, patch it and dump
# artifacts autonomously. HOST (shell/python/source escapes from the target
# session into the operator's machine) is deliberately excluded; an operator
# can add it via GEF_MCP_CAPABILITIES. Every non-read call still needs a
# per-call allow_mutation=True.
OWNED_CAPABILITIES = (READ, PROCESS, MUTATE, FS_WRITE)
OWNED_CAPABILITIES_CSV = ",".join(OWNED_CAPABILITIES)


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
  _word("interrupt"),
  _word("stop"),
]

# FS word-markers are matched against the command NAME only: usage prose is
# full of "dump"/"save" for printed output (`xxd`: "address to dump") and
# that prose is what misclassified a fifth of the catalog as fs-write.
_FS_NAME_PATTERNS = [
  _word("dump"),
  _word("save"),
]
# Flag patterns are matched against the full text: an output flag only
# means a file when an output-ish metavar follows (`heap chunks
# [-o PEEK_OFFSET]` uses -o for an offset, `-o FILE` really writes).
_FS_TEXT_PATTERNS = [
  re.compile(
    r"(?<![a-z0-9_-])-o[ =]+(file|filename|out|output|path|dir)\b", re.IGNORECASE
  ),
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
  (HOST, _HOST_PATTERNS, _HOST_PATTERNS),
  (PROCESS, _PROCESS_PATTERNS, _PROCESS_PATTERNS),
  (FS_WRITE, _FS_NAME_PATTERNS, _FS_TEXT_PATTERNS),
  (MUTATE, _MUTATE_PATTERNS, _MUTATE_PATTERNS),
)

# Curated overrides for commands whose danger is not visible in their name or
# syntax. The marker scan cannot see that `stub` writes target memory or that
# `ropper` shells out, so these are pinned explicitly and the verdict is
# exposed on every catalog entry.
_OVERRIDES = {
  "stub": MUTATE,
  "load-file": MUTATE,
  "kmod-load": HOST,
  "heap try-malloc": MUTATE,
  "heap try-free": MUTATE,
  "heap try-realloc": MUTATE,
  "heap try-calloc": MUTATE,
  "ropper": HOST,
  "rp": HOST,
  "saveo": FS_WRITE,
  "vmlinux-to-elf-apply": FS_WRITE,
  "dump-image": FS_WRITE,
  "heap dump-image": FS_WRITE,
  "proc-dump": FS_WRITE,
  "highmem-dump": FS_WRITE,
  # writes heap-tracer .log files via GefUtil.mkstemp (source-verified)
  "heap tracer": FS_WRITE,
  # -- verified read-only against the managed GEF source: these print a
  # dump of state to the command output and touch no files. Kept here
  # (not in the marker sets) because their names contain dump/save.
  "onegadget": READ,  # -o/--output-format selects a format, not a file
  "kpagecache": READ,  # renders binary output via a private temp file
  "dtor-dump": READ,
  "slab-dump": READ,
  "slob-dump": READ,
  "slub-dump": READ,
  "slub-tiny-dump": READ,
  "buddy-dump": READ,
  "stdio-dump": READ,
  "iouring-dump": READ,
  "vmalloc-dump": READ,
  "v8-dump-space": READ,
  "partition-alloc-dump": READ,
  "qemu-system-memory-region-dump": READ,
  "optee-ta-dump": READ,
  "optee-ta-dump dir": READ,
  "optee-ta-dump memory": READ,
  "optee-bget-dump": READ,
  "optee-smc-service-dump": READ,
  "newlib-heap-dump": READ,
  "bmalloc-heap-dump": READ,
  "dlmalloc-heap-dump": READ,
  "go-heap-dump": READ,
  "hoard-heap-dump": READ,
  "jemalloc-heap-dump": READ,
  "libpas-heap-dump": READ,
  "mesh-heap-dump": READ,
  "mimalloc-heap-dump": READ,
  "musl-heap-dump": READ,
  "obmalloc-heap-dump": READ,
  "rpmalloc-heap-dump": READ,
  "scalloc-heap-dump": READ,
  "scudo-heap-dump": READ,
  "sfmalloc-heap-dump": READ,
  "snmalloc-heap-dump": READ,
  "ssmalloc-heap-dump": READ,
  "streamflow-heap-dump": READ,
  "supermalloc-heap-dump": READ,
  "tbbmalloc-heap-dump": READ,
  "tcmalloc-heap-dump": READ,
  "tlsf-heap-dump": READ,
  "uclibc-ng-heap-dump": READ,
  "zend-heap-dump": READ,
  "zig-heap-dump": READ,
  # ambiguous (source hints at file output): left conservatively fs-write -
  # heap tracer, smart-memory-dump, smm-dump, uclibc-ng-dump-image
}

_OVERRIDE_KEYS = sorted(_OVERRIDES, key=len, reverse=True)


def _override_for(name: str) -> str | None:
  lowered = (name or "").strip().lower()
  for key in _OVERRIDE_KEYS:
    if lowered == key or lowered.startswith(key + " "):
      return _OVERRIDES[key]
  return None


def classify_gef_command(name: str, syntax: str = "", doc: str = "") -> str:
  """Classify a GEF command from its name and syntax.

  ``doc`` is accepted for interface symmetry and intentionally ignored.
  """
  override = _override_for(name)
  if override is not None:
    return override

  text = f"{name} {syntax}".lower()
  name = name.lower()
  for classification, name_patterns, text_patterns in _ORDERED:
    if any(pattern.search(name) for pattern in name_patterns):
      return classification
    if any(pattern.search(text) for pattern in text_patterns):
      return classification
  return READ


_VERB = re.compile(r"^\s*([a-zA-Z][a-zA-Z-]*)")

GDB_READ_VERBS = frozenset(
  {
    "x",
    "print",
    "p",
    "info",
    "disassemble",
    "bt",
    "backtrace",
    "frame",
    "thread",
    "ptype",
    "list",
    "display",
    "whatis",
    # debugger session state is not mutation: breakpoints and frame selection
    "break",
    "tbreak",
    "rbreak",
    "delete",
    "clear",
    "enable",
    "disable",
    "condition",
    "watch",
    "up",
    "down",
    "select-frame",
  }
)
GDB_PROCESS_VERBS = frozenset(
  {
    "until",
    "step",
    "stepi",
    "next",
    "nexti",
    "continue",
    "run",
    "starti",
    "attach",
    "detach",
    "kill",
    "finish",
    "advance",
    "return",
    "target",
    "interrupt",
    "stop",
  }
)
GDB_MUTATE_VERBS = frozenset({"call", "jump", "set"})
GDB_HOST_VERBS = frozenset({"python", "shell", "source", "dump", "define", "eval"})

# GDB accepts abbreviations; denying `b main` while allowing `break main` would
# read as arbitrary to a model, so the common ones resolve to their full verb.
_GDB_ABBREVIATIONS = {
  "c": "continue",
  "b": "break",
  "tb": "tbreak",
  "att": "attach",
  "n": "next",
  "s": "step",
  "si": "stepi",
  "ni": "nexti",
  "fin": "finish",
  "r": "run",
  "k": "kill",
  "d": "delete",
  "disas": "disassemble",
  "f": "frame",
  "l": "list",
}

GEF_READ_SUBCOMMANDS = frozenset(
  {
    "help",
    "status",
    "version",
    "arch-list",
    "avail-comm-list",
    "pyobj-list",
    "missing",
    "dump-commands",
  }
)


def classify_gdb_command(command: str) -> str | None:
  """Classify a raw GDB command line; ``None`` means denied as unrecognised."""
  match = _VERB.match(command or "")
  if not match:
    return None
  verb = _GDB_ABBREVIATIONS.get(match.group(1).lower(), match.group(1).lower())

  if verb == "gef":
    parts = (command or "").split()
    sub = parts[1].lower() if len(parts) > 1 else ""
    if sub in GEF_READ_SUBCOMMANDS:
      return READ
    if sub == "config":
      return HOST
    return None

  if verb in ("print", "p"):
    # `print foo()` calls code in the inferior, which is a target mutation
    # whatever the verb looks like.
    parts = (command or "").split(None, 1)
    expression = parts[1] if len(parts) > 1 else ""
    return MUTATE if "(" in expression else READ

  if verb in GDB_READ_VERBS:
    return READ
  if verb in GDB_HOST_VERBS:
    return HOST
  if verb in GDB_MUTATE_VERBS:
    return MUTATE
  if verb in GDB_PROCESS_VERBS:
    return PROCESS
  return None


def classify_gdb_command_lines(command: str) -> tuple[str, list[str]] | None:
  """Classify EVERY line of a raw GDB command string.

  gdb.execute runs each newline-terminated line, so a smuggled second line
  would otherwise execute without ever being policy-checked. Every
  non-empty line must classify; ``None`` is returned when any line is
  unrecognised. Otherwise the worst class and the per-line classes are
  returned, so callers gate on the most dangerous line.
  """
  lines = [line.strip() for line in (command or "").splitlines() if line.strip()]
  if not lines:
    return None
  classes: list[str] = []
  for line in lines:
    classification = classify_gdb_command(line)
    if classification is None:
      return None
    classes.append(classification)
  worst = max(classes, key=_CLASS_SEVERITY.get)  # type: ignore[arg-type]
  return worst, classes


_CLASS_SEVERITY = {
  READ: 0,
  FS_WRITE: 1,
  MUTATE: 2,
  PROCESS: 3,
  HOST: 4,
}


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
  """Bounded in-memory record of every non-read call."""

  def __init__(self, maxlen: int = 1000) -> None:
    self._entries: deque = deque(maxlen=maxlen)

  def record(self, session_id: str, tool: str, arguments: dict, outcome: str) -> None:
    self._entries.append(
      {
        "session": session_id,
        "tool": tool,
        "arguments": arguments,
        "outcome": outcome,
      }
    )

  def entries(self) -> list[dict]:
    return list(self._entries)
