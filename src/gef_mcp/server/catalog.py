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
    def from_dict(cls, data: dict) -> "CatalogEntry":
        name = data.get("name", "") or ""
        syntax = data.get("syntax", "") or ""
        doc = data.get("doc", "") or ""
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
            preconditions=data.get("preconditions") or {},
            policy_class=data.get("policy_class")
            or policy.classify_gef_command(name, syntax, doc),
        )


def _tokens(text: str) -> set:
    return set(_TOKEN.findall(text.lower()))


def _score(entry: CatalogEntry, query_tokens: list) -> float:
    name_tokens = _tokens(entry.name)
    for alias in entry.aliases:
        name_tokens |= _tokens(alias)
    category_tokens = _tokens(entry.category)
    text_tokens = _tokens(f"{entry.summary} {entry.doc}")

    score = 0.0
    for token in query_tokens:
        if token in name_tokens:
            score += 3.0
        if token in category_tokens:
            score += 1.5
        if token in text_tokens:
            score += 1.0
    return score


def _applicable(entry: CatalogEntry, state: dict) -> bool:
    """Would this command even run in the session's current state?"""
    pre = entry.preconditions or {}
    present = state.get("target_present", state.get("running"))
    if pre.get("requires_running") and present is False:
        return False
    required_modes = pre.get("required_modes") or []
    if required_modes and state.get("mode") not in required_modes:
        return False
    if state.get("mode") in (pre.get("excluded_modes") or []):
        return False
    if pre.get("requires_kernel") and state.get("kernel") is not True:
        return False
    if pre.get("requires_arch_set") and state.get("arch") is None:
        return False
    required_archs = pre.get("required_archs") or []
    if required_archs and state.get("arch") not in required_archs:
        return False
    if state.get("arch") in (pre.get("excluded_archs") or []):
        return False
    return True


class Catalog:
    def __init__(self, entries: list) -> None:
        self._entries: list[CatalogEntry] = list(entries)
        self._by_name: dict = {}
        for entry in self._entries:
            self._by_name.setdefault(entry.name, entry)
            for alias in entry.aliases:
                self._by_name.setdefault(alias, entry)

    @classmethod
    def from_entries(cls, entries: list) -> "Catalog":
        return cls([CatalogEntry.from_dict(entry) for entry in entries])

    def get(self, name: str) -> CatalogEntry | None:
        return self._by_name.get(name)

    def names(self) -> list:
        return [entry.name for entry in self._entries]

    def entries(self) -> list:
        return list(self._entries)

    def search(self, query: str, state: dict | None = None, limit: int = 10) -> list:
        query_tokens = _TOKEN.findall(query.lower())
        if not query_tokens:
            return []

        scored = []
        for entry in self._entries:
            if state is not None and not _applicable(entry, state):
                continue
            score = _score(entry, query_tokens)
            if score > 0:
                scored.append((score, entry))

        scored.sort(key=lambda pair: (-pair[0], len(pair[1].name)))
        return [entry for _, entry in scored[:limit]]
