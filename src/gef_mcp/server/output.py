"""Output shaping: ANSI stripping, byte caps, pagination and envelopes.

Standard library only. Every tool response goes through here, so no tool can
dump megabytes of coloured text into a model's context.
"""

from __future__ import annotations

import re
from typing import Any

DEFAULT_MAX_BYTES = 200_000

_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences, keeping the printable text."""
    return _ANSI.sub("", text)


def cap(text: str, max_bytes: int = DEFAULT_MAX_BYTES) -> dict:
    """Strip ANSI and clip to a byte budget on a character boundary."""
    clean = strip_ansi(text or "")
    raw = clean.encode("utf-8")
    total = len(raw)
    if total <= max_bytes:
        return {"text": clean, "truncated": False, "bytes": total, "total_bytes": total}

    clipped = raw[:max_bytes].decode("utf-8", errors="ignore")
    return {
        "text": clipped,
        "truncated": True,
        "bytes": len(clipped.encode("utf-8")),
        "total_bytes": total,
    }


def paginate(items: list, offset: int = 0, limit: int = 50) -> dict:
    """Return one window of a list plus enough metadata to fetch the next."""
    total = len(items)
    start = max(0, min(offset, total))
    size = max(1, limit)
    window = list(items[start:start + size])
    return {
        "items": window,
        "offset": start,
        "limit": size,
        "total": total,
        "has_more": start + len(window) < total,
    }


def envelope(*, state: dict, payload: dict, hints: list | None = None,
             truncated: bool = False) -> dict:
    """Wrap a tool result with the session state and next-step hints."""
    return {
        "session": state,
        "data": payload,
        "hints": list(hints or []),
        "truncated": truncated,
    }
