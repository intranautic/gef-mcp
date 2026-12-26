"""Support-ZIP export: session traces, diagnostics and session state.

Standard library only, plus the doctor for the diagnostics member. The
archive is a schema-1 ZIP: a ``gef-mcp-logs.json`` table of contents with
sha256 checksums, then the collected files under stable names. Tokens never
enter the archive: ``agent.token``/``*.token`` files are excluded outright and
any candidate whose content contains a bridge token value is dropped and
reported. Artifacts dumps are never traversed.
"""

from __future__ import annotations

import hashlib
import json
import os
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from gef_mcp.server import doctor

TOC_NAME = "gef-mcp-logs.json"


def default_home() -> Path:
  env = os.environ.get("GEF_MCP_HOME")
  return Path(env) if env else Path.home() / ".local" / "share" / "gef-mcp"


def build_archive(out: Path, home: Path | None = None) -> dict:
  """Collect traces, diagnostics and session state into a ZIP at ``out``.

  Returns ``{"archive", "files", "skipped"}`` where ``files`` lists the member
  names in the archive and ``skipped`` reports excluded candidates with a
  reason.
  """
  home = Path(home) if home is not None else default_home()
  out = Path(out)
  tokens = _token_values(home)

  members: list[tuple[str, bytes, str]] = []  # (member name, bytes, source path)
  skipped: list[str] = []
  taken: set[str] = set()

  for path in sorted((home / "sessions").glob("*.jsonl")):
    if not path.is_file():
      continue
    data, reason = _trace_member(path, tokens)
    if data is None:
      skipped.append(f"{path}: {reason}")
      continue
    members.append((_unique_name(f"sessions/{path.name}", taken), data, str(path)))

  members.append(
    (_unique_name("diagnostics.txt", taken), _diagnostics(home, tokens), "doctor")
  )

  lock = home / "gef" / "gef.lock"
  if lock.is_file():
    data = _read_clean(lock, tokens, skipped)
    if data is not None:
      members.append((_unique_name("gef.lock", taken), data, str(lock)))

  for path in sorted((home / "tmp").glob("*/gdb.log")):
    if not path.is_file():
      continue
    data = _read_clean(path, tokens, skipped)
    if data is not None:
      name = _unique_name(f"logs/{path.parent.name}-gdb.log", taken)
      members.append((name, data, str(path)))

  toc = {
    "schema": 1,
    "created": datetime.now(timezone.utc).isoformat(),
    "files": [
      {
        "name": name,
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
        "source": source,
      }
      for name, data, source in members
    ],
  }

  out.parent.mkdir(parents=True, exist_ok=True)
  tmp = out.with_name(f"{out.name}.tmp-{os.getpid()}")
  try:
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zf:
      zf.writestr(TOC_NAME, json.dumps(toc, indent=2) + "\n")
      for name, data, _source in members:
        zf.writestr(name, data)
    os.replace(tmp, out)
  finally:
    if tmp.exists():
      tmp.unlink(missing_ok=True)
  return {
    "archive": str(out),
    "files": [TOC_NAME] + [name for name, _data, _source in members],
    "skipped": skipped,
  }


def _trace_member(path: Path, tokens: list[str]) -> tuple[bytes | None, str]:
  """Read a trace file; ``(None, reason)`` when it must not be archived."""
  try:
    data = path.read_bytes()
  except OSError as exc:
    return None, f"unreadable ({exc})"
  text = data.decode("utf-8", errors="replace")
  if not any(_json_event(line) == "call_started" for line in text.splitlines()):
    return None, "lifecycle-only trace (no call_started)"
  if _contains_token(text, tokens):
    return None, "contains a bridge token"
  return data, ""


def _json_event(line: str) -> str | None:
  try:
    entry = json.loads(line)
  except ValueError:
    return None
  value = entry.get("event") if isinstance(entry, dict) else None
  return value if isinstance(value, str) else None


def _diagnostics(home: Path, tokens: list[str]) -> bytes:
  try:
    checks, _ok = doctor.run_doctor(quick=True, gef_home=home)
    text = doctor.format_checks(checks) + "\n"
  except Exception as exc:  # a failing doctor must never block the export
    text = f"doctor failed: {exc}\n"
  for token in tokens:
    text = text.replace(token, "[redacted]")
  return text.encode("utf-8")


def _read_clean(path: Path, tokens: list[str], skipped: list[str]) -> bytes | None:
  """Read a candidate file, or report it in ``skipped`` if it carries a token."""
  try:
    data = path.read_bytes()
  except OSError as exc:
    skipped.append(f"{path}: unreadable ({exc})")
    return None
  if _contains_token(data.decode("utf-8", errors="replace"), tokens):
    skipped.append(f"{path}: contains a bridge token")
    return None
  return data


def _token_values(home: Path) -> list[str]:
  """Every bridge token value on disk under ``home`` (bounded glob depth)."""
  values = []
  tmp = home / "tmp"
  candidates = []
  try:
    candidates = list(home.glob("*.token"))
    if tmp.is_dir():
      candidates += list(tmp.glob("*.token")) + list(tmp.glob("*/*.token"))
  except OSError:
    candidates = []
  for path in candidates:
    try:
      value = path.read_text(encoding="utf-8").strip()
    except OSError, ValueError:
      continue
    if value:
      values.append(value)
  return values


def _contains_token(text: str, tokens: list[str]) -> bool:
  return any(token in text for token in tokens)


def _unique_name(name: str, taken: set[str]) -> str:
  """First free member name; collisions get a numbered suffix before the suffix."""
  if name not in taken:
    taken.add(name)
    return name
  stem, _, suffix = name.rpartition(".")
  base = f"{stem}-" if stem else f"{name}-"
  extension = f".{suffix}" if stem else ""
  counter = 2
  while (candidate := f"{base}{counter}{extension}") in taken:
    counter += 1
  taken.add(candidate)
  return candidate
