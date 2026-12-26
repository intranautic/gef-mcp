"""Persistent JSONL session traces and agent-hook-link consumption.

Standard library only. One trace file per server process under
``<home>/sessions/<server-id>.jsonl``; every line is a small schema-1 record
(``v``/``ts``/``server``/``pid``/``agent``/``event`` plus event fields).
Traces persist only what callers pass: no command output, no tokens. A write
failure never raises — it increments the ``dropped`` counter instead.
"""

from __future__ import annotations

import json
import os
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCHEMA_VERSION = 1
ARGUMENTS_MAX_CHARS = 200
LINK_MAX_AGE = timedelta(hours=1)


class Trace:
  """Append-only JSONL trace for one server process."""

  def __init__(
    self, home: Path, server_id: str | None = None, agent: str | None = None
  ) -> None:
    self._home = Path(home)
    self._server_id = (
      server_id
      if server_id
      else (os.environ.get("GEF_MCP_ID") or uuid.uuid4().hex[:12])
    )
    self._agent = agent if agent is not None else os.environ.get("GEF_MCP_AGENT")
    self._path = self._home / "sessions" / f"{self._server_id}.jsonl"
    self._lock = threading.Lock()
    self._handle = None
    self._dropped = 0

  @property
  def server_id(self) -> str:
    return self._server_id

  @property
  def path(self) -> Path:
    return self._path

  @property
  def dropped(self) -> int:
    """Records lost to write failures since the Trace was created."""
    return self._dropped

  def record(self, event: str, **fields) -> None:
    """Append one record; a write failure counts as dropped, never raises."""
    entry = {
      "v": SCHEMA_VERSION,
      "ts": datetime.now(timezone.utc).isoformat(),
      "server": self._server_id,
      "pid": os.getpid(),
      "agent": self._agent,
      "event": event,
    }
    entry.update(fields)
    try:
      line = json.dumps(entry, default=str)
    except TypeError, ValueError:
      self._dropped += 1
      return
    with self._lock:
      try:
        if self._handle is None:
          self._path.parent.mkdir(parents=True, exist_ok=True)
          self._handle = self._path.open("a", encoding="utf-8")
        self._handle.write(line + "\n")
        self._handle.flush()
      except OSError:
        self._dropped += 1
        self._close()

  def call_started(self, call_id: str, tool: str, arguments: object) -> None:
    self.record(
      "call_started", call_id=call_id, tool=tool, arguments=_bounded(arguments)
    )

  def call_finished(
    self,
    call_id: str,
    outcome: str,
    duration_ms: int,
    error: str | None = None,
  ) -> None:
    self.record(
      "call_finished",
      call_id=call_id,
      outcome=outcome,
      duration_ms=int(duration_ms),
      error=None if error is None else str(error),
    )

  def _close(self) -> None:
    """Drop a broken handle so the next record can reopen; caller holds the lock."""
    if self._handle is None:
      return
    try:
      self._handle.close()
    except OSError:
      pass
    self._handle = None


def _bounded(arguments: object) -> str:
  """Render arguments as one short string; never carries command output."""
  text = arguments if isinstance(arguments, str) else json.dumps(arguments, default=str)
  return text[:ARGUMENTS_MAX_CHARS]


def consume_hook_links(trace: Trace, home: Path) -> int:
  """Record fresh agent-session links from ``<home>/hooks/*.json``.

  The producer (``gef-mcp hook``) writes one link per agent turn. Every link
  read here is consumed: a link whose ``ts`` is within the last hour is
  recorded into the trace, everything else (stale, corrupt, malformed) is
  deleted silently. Returns how many links were recorded.
  """
  directory = Path(home) / "hooks"
  try:
    links = sorted(directory.glob("*.json"))
  except OSError:
    return 0
  now = datetime.now(timezone.utc)
  recorded = 0
  for path in links:
    try:
      data = json.loads(path.read_text(encoding="utf-8"))
    except OSError, ValueError:
      _unlink(path)
      continue
    if not isinstance(data, dict):
      _unlink(path)
      continue
    agent = data.get("agent")
    session_path = data.get("session_path")
    if not isinstance(agent, str) or not isinstance(session_path, str):
      _unlink(path)
      continue
    ts = _parse_ts(data.get("ts"))
    if ts is not None and now - ts <= LINK_MAX_AGE:
      trace.record("agent_session", agent=agent, session_path=session_path)
      recorded += 1
    _unlink(path)
  return recorded


def _parse_ts(raw: object) -> datetime | None:
  """Parse a link's ``ts``; naive values are read as UTC."""
  if not isinstance(raw, str):
    return None
  try:
    ts = datetime.fromisoformat(raw)
  except ValueError:
    return None
  if ts.tzinfo is None:
    ts = ts.replace(tzinfo=timezone.utc)
  return ts


def _unlink(path: Path) -> None:
  try:
    path.unlink(missing_ok=True)
  except OSError:
    pass
