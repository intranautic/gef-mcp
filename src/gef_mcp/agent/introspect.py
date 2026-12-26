"""Introspect a live GEF command registry into catalog entries.

Standard library only: this module is imported inside GDB's interpreter. Every
attribute read is defensive, because a remote session may be running a
different revision of the fork than the one we were written against.
"""

from __future__ import annotations

import argparse
import hashlib
from typing import Any, Iterable, Mapping

EMPTY_SCHEMA: dict = {"type": "object", "properties": {}}


def _type_name(action: argparse.Action) -> str:
    if isinstance(action, (argparse._StoreTrueAction, argparse._StoreFalseAction)):
        return "boolean"
    if action.type is int:
        return "integer"
    if action.type is float:
        return "number"
    return "string"


def parser_to_schema(parser: Any) -> dict:
    """Turn an argparse parser into a JSON-Schema-shaped object.

    Never raises: a parser we cannot read yields an empty object schema, which
    is what a command with no arguments legitimately produces anyway.
    """
    try:
        properties: dict = {}
        required: list[str] = []
        for action in parser._actions:
            if type(action).__name__ == "_HelpAction":
                continue
            if isinstance(action, argparse._SubParsersAction):
                properties["subcommand"] = {
                    "type": "string",
                    "enum": sorted(action.choices.keys()),
                }
                continue
            dest = getattr(action, "dest", None)
            if not dest or dest == "help":
                continue
            properties[dest] = {"type": _type_name(action)}
            if not action.option_strings:
                if action.nargs not in ("?", "*"):
                    required.append(dest)
            elif getattr(action, "required", False):
                required.append(dest)
        schema: dict = {"type": "object", "properties": properties}
        if required:
            schema["required"] = required
        return schema
    except Exception:
        return {"type": "object", "properties": {}}


def _empty_preconditions() -> dict:
    return {
        "requires_running": False,
        "requires_local_target": False,
        "requires_kernel": False,
        "kernel_or_kpti_disabled": False,
        "requires_arch_set": False,
        "kvm_disabled": False,
        "smp_disabled": False,
        "required_modes": [],
        "excluded_modes": [],
        "required_archs": [],
        "excluded_archs": [],
        "modules": [],
        "timeout": None,
    }


def decode_preconditions(decorators: Iterable[Any]) -> dict:
    """Decode GEF's recorded decorator list into explicit preconditions."""
    pre = _empty_preconditions()
    for entry in decorators or ():
        if isinstance(entry, (tuple, list)):
            name = str(entry[0]) if entry else ""
            args = tuple(entry[1]) if len(entry) > 1 else ()
        else:
            name, args = str(entry), ()
        suffix = name.rsplit(".", 1)[-1]

        if suffix == "only_if_gdb_running":
            pre["requires_running"] = True
        elif suffix == "only_if_gdb_target_local":
            pre["requires_local_target"] = True
        elif suffix == "only_if_in_kernel":
            pre["requires_kernel"] = True
        elif suffix in ("only_if_in_kernel_or_kpti_disabled", "in_kernel_or_kpti_disabled"):
            pre["kernel_or_kpti_disabled"] = True
        elif suffix == "require_arch_set":
            pre["requires_arch_set"] = True
        elif suffix == "only_if_kvm_disabled":
            pre["kvm_disabled"] = True
        elif suffix == "only_if_smp_disabled":
            pre["smp_disabled"] = True
        elif suffix == "only_if_specific_gdb_mode":
            pre["required_modes"] = [str(a) for a in args]
        elif suffix == "exclude_specific_gdb_mode":
            pre["excluded_modes"] = [str(a) for a in args]
        elif suffix == "only_if_specific_arch":
            pre["required_archs"] = [str(a) for a in args]
        elif suffix == "exclude_specific_arch":
            pre["excluded_archs"] = [str(a) for a in args]
        elif suffix == "timeout":
            pre["timeout"] = float(args[0]) if args else None
        elif suffix.startswith("load_"):
            pre["modules"].append(suffix[len("load_"):])
    return pre


def _decorators_of(obj: Any) -> Iterable[Any]:
    for holder in ("do_invoke", "invoke"):
        fn = getattr(obj, holder, None)
        if fn is not None and hasattr(fn, "gef_decorators"):
            return getattr(fn, "gef_decorators") or ()
    return ()


def build_catalog(commands: Mapping[str, Any]) -> list[dict]:
    """Build one catalog entry per live command object.

    A command we cannot read yields safe defaults plus an ``introspect_error``
    note, so one malformed decorator never costs us the whole catalog.
    """
    entries: list[dict] = []
    for key, obj in commands.items():
        doc = getattr(obj, "__doc__", "") or ""
        summary = next((line.strip() for line in doc.splitlines() if line.strip()), "")
        entry = {
            "name": getattr(obj, "_cmdline_", None) or key,
            "aliases": list(getattr(obj, "_aliases_", None) or []),
            "category": getattr(obj, "_category_", "") or "",
            "summary": summary,
            "doc": doc,
            "example": getattr(obj, "_example_", "") or "",
            "note": getattr(obj, "_note_", "") or "",
            "syntax": getattr(obj, "_syntax_", "") or "",
            "schema": dict(EMPTY_SCHEMA),
            "preconditions": _empty_preconditions(),
        }
        try:
            parser = getattr(obj, "parser", None)
            if parser is not None:
                entry["schema"] = parser_to_schema(parser)
            entry["preconditions"] = decode_preconditions(_decorators_of(obj))
        except Exception as exc:
            entry["introspect_error"] = f"{type(exc).__name__}: {exc}"
        entries.append(entry)
    return entries


def catalog_version(commands: Mapping[str, Any] | None) -> dict:
    """Cheap change detector: the server re-introspects only when this moves."""
    names = sorted(str(getattr(obj, "_cmdline_", None) or key)
                   for key, obj in (commands or {}).items())
    digest = hashlib.sha256("\n".join(names).encode("utf-8")).hexdigest()
    return {"count": len(names), "digest": digest}
