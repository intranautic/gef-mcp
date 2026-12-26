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


def collapse_progress(text: str) -> str:
  """Collapse carriage-return-overwritten frames, keeping the final frame.

  Progress bars (tqdm inside GEF commands) emit ``\\r``-separated frames on
  one physical line; every frame but the last is stale screen debris. For
  each line keep the last frame with content, so ``a\\r b\\r c`` reads ``c``
  and a line ending on a bare ``\\r`` keeps the frame it reset.
  """
  lines = []
  for line in text.split("\n"):
    if "\r" in line:
      frames = line.split("\r")
      final = frames[-1]
      if not final.strip() and len(frames) > 1:
        final = frames[-2]
      line = final
    lines.append(line)
  return "\n".join(lines)


def normalize_ws(text: str) -> str:
  """Trim trailing whitespace per line and collapse blank-line runs.

  Terminal output accumulates padding spaces before newlines and streams of
  blank lines from verbose commands; neither carries information for a model
  reader. Inner spacing is untouched, so columnar output stays aligned.
  """
  lines = [line.rstrip() for line in text.split("\n")]
  out: list[str] = []
  blanks = 0
  for line in lines:
    if line == "":
      blanks += 1
      if blanks > 1:
        continue
    else:
      blanks = 0
    out.append(line)
  return "\n".join(out)


def cap(text: str, max_bytes: int = DEFAULT_MAX_BYTES) -> dict:
  """Strip ANSI, collapse progress frames, normalize whitespace and clip."""
  clean = normalize_ws(collapse_progress(strip_ansi(text or "")))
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
  window = list(items[start : start + size])
  return {
    "items": window,
    "offset": start,
    "limit": size,
    "total": total,
    "has_more": start + len(window) < total,
  }


def envelope(
  *, state: dict, payload: dict, hints: list | None = None, truncated: bool = False
) -> dict:
  """Wrap a tool result with the session state and next-step hints."""
  return {
    "session": state,
    "data": payload,
    "hints": list(hints or []),
    "truncated": truncated,
  }
