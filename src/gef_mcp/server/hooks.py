"""Agent-hook links: correlate an agent transcript with server session traces.

``gef-mcp hook --agent <kind> --session-path <transcript>`` writes a small
JSON link file under ``<home>/hooks``; the next server start reads the fresh
links and records the correlation into its session trace. Links older than
one hour are swept on every write (and by :func:`sweep`), so the directory
only ever holds links a starting server can still consume.
"""

from __future__ import annotations

import json
import os
import re
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

LINK_VERSION = 1
"""Schema version written into every link file."""

MAX_AGE = timedelta(hours=1)
"""Links older than this are swept instead of consumed."""

_AGENT_RE = re.compile(r"[a-z0-9-]+")


def default_home() -> Path:
  """GEF_MCP_HOME if set, else ``~/.local/share/gef-mcp`` (see app.py)."""
  env = os.environ.get("GEF_MCP_HOME")
  return Path(env) if env else Path.home() / ".local" / "share" / "gef-mcp"


def _hooks_dir(home: Path | None) -> Path:
  return (home or default_home()) / "hooks"


def _parse_ts(raw: object) -> datetime | None:
  """Parse a link's ``ts`` field; naive values are read as UTC."""
  if not isinstance(raw, str):
    return None
  try:
    ts = datetime.fromisoformat(raw)
  except ValueError:
    return None
  if ts.tzinfo is None:
    ts = ts.replace(tzinfo=UTC)
  return ts


def _mtime(path: Path) -> datetime | None:
  try:
    return datetime.fromtimestamp(path.stat().st_mtime, tz=UTC)
  except OSError:
    return None


def record(
  *, agent: str, session_path: str, home: Path | None = None,
  enabled: bool | None = None,
) -> Path:
  """Write one hook link and return its path.

  The transcript does not have to exist yet - the agent host may create it
  after linking. Stale links are swept before the new one is written.
  """
  from gef_mcp.server.trace import history_enabled

  if not (history_enabled() if enabled is None else enabled):
    raise RuntimeError("persistent history is disabled; set GEF_MCP_TRACE=1")
  tag = str(agent).lower()
  if not tag:
    raise ValueError("agent must be a non-empty [a-z0-9-] tag")
  if not _AGENT_RE.fullmatch(tag):
    raise ValueError(f"agent must be lowercase [a-z0-9-] after lowering, got {agent!r}")
  if not session_path:
    raise ValueError("session_path must be a non-empty string")

  resolved = home or default_home()
  sweep(resolved)
  directory = resolved / "hooks"
  directory.mkdir(parents=True, exist_ok=True)

  now = datetime.now(UTC)
  name = f"{tag}-{now.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:6]}.json"
  path = directory / name
  payload = {
    "v": LINK_VERSION,
    "agent": tag,
    "session_path": str(session_path),
    "ts": now.isoformat(),
  }
  path.write_text(json.dumps(payload, indent=2) + "\n")
  path.chmod(0o600)
  return path


def sweep(home: Path | None = None) -> int:
  """Delete stale links; return how many were removed.

  A link is stale when its ``ts`` field (or, if that is missing or
  unparsable, the file mtime) is older than :data:`MAX_AGE`; both known
  timestamps are checked, so a backdated mtime or an old ``ts`` each suffice.
  Files that are not valid JSON are corrupt links and are always removed.
  """
  directory = _hooks_dir(home)
  if not directory.is_dir():
    return 0
  now = datetime.now(UTC)
  deleted = 0
  for path in sorted(directory.iterdir()):
    if not path.is_file():
      continue
    try:
      data = json.loads(path.read_text())
    except ValueError, OSError:
      path.unlink(missing_ok=True)
      deleted += 1
      continue
    ts = _parse_ts(data.get("ts")) if isinstance(data, dict) else None
    ages = [now - known for known in (ts, _mtime(path)) if known is not None]
    if ages and max(ages) <= MAX_AGE:
      continue
    try:
      path.unlink()
    except OSError:
      continue
    deleted += 1
  return deleted


def list_links(home: Path | None = None) -> list[dict]:
  """Parse and return the remaining link files (tests/debugging helper)."""
  directory = _hooks_dir(home)
  if not directory.is_dir():
    return []
  links: list[dict] = []
  for path in sorted(directory.iterdir()):
    if not path.is_file():
      continue
    try:
      data = json.loads(path.read_text())
    except ValueError, OSError:
      continue
    if isinstance(data, dict):
      links.append(data)
  return links
