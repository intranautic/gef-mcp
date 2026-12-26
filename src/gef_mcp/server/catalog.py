"""Catalog model and state-aware search. Standard library only.

The catalog is rebuilt from the agent's live introspection, so it always
describes the GEF that is actually running in that session.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from gef_mcp.server import policy

_TOKEN = re.compile(r"[a-z0-9_]+")

# GDB reports target arch names of its own choosing — qemu-system x86_64 says
# "i386:x86-64" — while catalog preconditions use GEF's arch tokens ("x86_64").
# This is the ONE place arch strings are normalized: comparisons against
# required_archs / excluded_archs go through normalize_arch, so kernel
# sessions are not falsely denied; unknown strings pass through unchanged and
# state keeps the raw gdb string untouched (normalization lives here, not in
# the agent's snapshot, so stale shims benefit too).
_ARCH_ALIASES = {
  "i386:x86-64": "x86_64",
  "x86-64": "x86_64",
  "i386": "x86_32",
  "aarch64": "ARM64",
}


def normalize_arch(arch: Any) -> Any:
  """Map a GDB arch string onto the GEF token used in preconditions."""
  if arch is None:
    return None
  return _ARCH_ALIASES.get(arch, arch)


@dataclass(frozen=True)
class CatalogEntry:
  name: str
  aliases: list
  category: str
  summary: str
  doc: str
  example: str
  note: str
  syntax: str
  schema: dict
  preconditions: dict
  policy_class: str

  @classmethod
  def from_dict(cls, data: dict) -> CatalogEntry:
    name = data.get("name", "") or ""
    syntax = data.get("syntax", "") or ""
    doc = data.get("doc", "") or ""
    preconditions = dict(data.get("preconditions") or {})
    note = _MODULE_NOTES.get(name)
    if note is not None:
      preconditions["module_note"] = note
    return cls(
      name=name,
      aliases=list(data.get("aliases") or []),
      category=data.get("category", "") or "",
      summary=data.get("summary", "") or "",
      doc=doc,
      example=data.get("example", "") or "",
      note=data.get("note", "") or "",
      syntax=syntax,
      schema=data.get("schema") or {},
      preconditions=preconditions,
      policy_class=data.get("policy_class")
      or policy.classify_gef_command(name, syntax, doc),
    )


def _tokens(text: str) -> set:
  return set(_TOKEN.findall(text.lower()))


# Research vocabulary -> tokens actually present in GEF names/categories/text.
# Without this, "kernel" matched stray doc mentions (rp/ps) while the real
# kernel commands (ktask, ksyms, ... in category 06-*, modes qemu/kgdb) scored 0.
_SYNONYMS = {
  "kernel": ("qemu", "kgdb", "kvm"),
  "protections": ("checksec", "canary", "nx", "pie", "relro"),
  "mitigations": ("checksec", "canary", "nx", "pie", "relro"),
  "heap": ("tcache", "malloc", "chunk", "chunks", "bin", "bins", "arena"),
  "rop": ("gadget", "gadgets"),
  "gadgets": ("rop", "gadget"),
  "crash": ("context", "backtrace", "xinfo", "vmmap"),
  "syscall": ("syscalls",),
  "syscalls": ("syscall",),
  "mappings": ("vmmap", "maps", "proc"),
  "breakpoints": ("break", "breakpoint"),
  "pattern": ("cyclic",),
  "exploit": ("gadget", "gadgets", "pattern", "canary"),
  # "symbolic" appears in no scored field of GEF's angr entry (name, alias,
  # category, summary, doc) - only in its note, which _score never reads -
  # so the intent has to map onto the command name.
  "symbolic": ("angr",),
  # kernel symbol resolution: the -apply loaders carry the tokens in their
  # names while the KASLR/kallsyms wording lives only in their summaries.
  "kaslr": ("vmlinux", "ksymaddr", "kallsyms"),
  "kallsyms": ("vmlinux", "ksymaddr", "kaslr"),
}

# Some GEF commands need a python module the managed GEF venv does not carry
# (angr publishes no py3.14 wheels, like ropper). The agent snapshot cannot
# probe imports, so state can never turn the gap into a blocking rule; the
# curated note rides with the preconditions and command_detail surfaces it
# next to them (slimming keeps it only for commands that have a note).
_MODULE_NOTES = {
  "angr": (
    "requires the angr python module; not provisioned in the managed GEF "
    "venv (no py3.14 wheels) — see README known limitations"
  ),
}


def _score(entry: CatalogEntry, query_tokens: list) -> float:
  name_tokens = _tokens(entry.name)
  for alias in entry.aliases:
    name_tokens |= _tokens(alias)
  category_tokens = _tokens(entry.category)
  text_tokens = _tokens(f"{entry.summary} {entry.doc}")

  score = 0.0
  for token in query_tokens:
    expanded = {token, *_SYNONYMS.get(token, ())}
    if expanded & name_tokens:
      score += 3.0
    if (expanded & category_tokens) or (
      token == "kernel" and entry.category.startswith("06")
    ):
      score += 2.0
    if expanded & text_tokens:
      score += 1.0
  phrase = " ".join(query_tokens)
  if phrase and phrase in entry.name.lower():
    score += 6.0
  return score


def _blocker(entry: CatalogEntry, state: dict) -> str | None:
  """Why this command cannot run in the session's current state, or None."""
  pre = entry.preconditions or {}
  present = state.get("target_present", state.get("running"))
  required_modes = pre.get("required_modes") or []
  if required_modes and state.get("mode") not in required_modes:
    return (
      f"requires mode {' or '.join(required_modes)} (current mode: {state.get('mode')})"
    )
  if state.get("mode") in (pre.get("excluded_modes") or []):
    return f"not available in {state.get('mode')} mode"
  if pre.get("requires_kernel") and state.get("kernel") is not True:
    return "requires a kernel target (QEMU gdbstub or KGDB session)"
  if pre.get("requires_arch_set") and state.get("arch") is None:
    return "requires a target architecture (load a program first)"
  required_archs = pre.get("required_archs") or []
  if required_archs and normalize_arch(state.get("arch")) not in required_archs:
    return f"requires arch {' or '.join(required_archs)} (current: {state.get('arch')})"
  if normalize_arch(state.get("arch")) in (pre.get("excluded_archs") or []):
    return f"not available for arch {state.get('arch')}"
  if pre.get("requires_running") and present is False:
    return "requires a running target (run/continue to a stop first)"
  return None


def _applicable(entry: CatalogEntry, state: dict) -> bool:
  """Would this command even run in the session's current state?"""
  return _blocker(entry, state) is None


def blocker_reason(entry: CatalogEntry, state: dict) -> str | None:
  """Public view of :func:`_blocker` for the tool layer."""
  return _blocker(entry, state)


def next_state_change(entry: CatalogEntry, state: dict) -> str | None:
  """Canonical action that would unblock ``entry``, or None.

  Mirrors :func:`_blocker` branch for branch so every prose reason has a
  machine-usable counterpart; keep the two in sync when preconditions grow.
  """
  pre = entry.preconditions or {}
  present = state.get("target_present", state.get("running"))
  required_modes = pre.get("required_modes") or []
  if required_modes and state.get("mode") not in required_modes:
    return (
      f"open a session in {' or '.join(required_modes)} mode "
      f"(current mode: {state.get('mode')})"
    )
  if state.get("mode") in (pre.get("excluded_modes") or []):
    return f"reopen the session outside {state.get('mode')} mode, then retry"
  if pre.get("requires_kernel") and state.get("kernel") is not True:
    return "start a kernel session (QEMU gdbstub or KGDB), then retry"
  if pre.get("requires_arch_set") and state.get("arch") is None:
    return "load a program to set the architecture, then retry"
  required_archs = pre.get("required_archs") or []
  if required_archs and normalize_arch(state.get("arch")) not in required_archs:
    return (
      f"load a {' or '.join(required_archs)} target "
      f"(current arch: {state.get('arch')})"
    )
  if normalize_arch(state.get("arch")) in (pre.get("excluded_archs") or []):
    return (
      "load a target with a supported architecture "
      f"(current arch: {state.get('arch')})"
    )
  if pre.get("requires_running") and present is False:
    return "run the target to a stop (starti/run/continue) then retry"
  return None


class Catalog:
  def __init__(self, entries: list) -> None:
    self._entries: list[CatalogEntry] = list(entries)
    self._by_name: dict = {}
    for entry in self._entries:
      self._by_name.setdefault(entry.name, entry)
      for alias in entry.aliases:
        self._by_name.setdefault(alias, entry)

  @classmethod
  def from_entries(cls, entries: list) -> Catalog:
    return cls([CatalogEntry.from_dict(entry) for entry in entries])

  def get(self, name: str) -> CatalogEntry | None:
    return self._by_name.get(name)

  def names(self) -> list:
    return [entry.name for entry in self._entries]

  def entries(self) -> list:
    return list(self._entries)

  def search(self, query: str, state: dict | None = None, limit: int = 10) -> list:
    return self.search_grouped(query, state=state, limit=limit)["available"]

  def search_grouped(
    self,
    query: str,
    state: dict | None = None,
    limit: int = 10,
    unavailable_limit: int | None = None,
  ) -> dict:
    """Ranked matches split by whether they can run in ``state``.

    Unavailable-but-relevant commands are reported with the blocking reason
    instead of being silently filtered, so the agent can tell "no such
    command" from "not in this state yet" (e.g. heap before run, kernel
    commands outside a KGDB/QEMU session).
    """
    query_tokens = _TOKEN.findall(query.lower())
    if not query_tokens:
      # same keys as the normal path below: callers (Tools.search_commands)
      # read available_total / unavailable_total, and an empty query must
      # answer as data instead of raising KeyError
      return {
        "available": [],
        "available_total": 0,
        "unavailable": [],
        "unavailable_total": 0,
      }
    if unavailable_limit is None:
      unavailable_limit = limit

    available, unavailable = [], []
    for entry in self._entries:
      score = _score(entry, query_tokens)
      if score <= 0:
        continue
      reason = _blocker(entry, state) if state is not None else None
      if reason is None:
        available.append((score, entry))
      else:
        unavailable.append((score, entry, reason))

    available.sort(key=lambda pair: (-pair[0], len(pair[1].name)))
    unavailable.sort(key=lambda pair: (-pair[0], len(pair[1].name)))
    return {
      "available": [entry for _, entry in available[:limit]],
      "available_total": len(available),
      "unavailable": [
        (entry, reason) for _, entry, reason in unavailable[:unavailable_limit]
      ],
      "unavailable_total": len(unavailable),
    }
