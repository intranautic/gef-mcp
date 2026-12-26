"""Opt-in, privacy-preserving JSONL history and hook-link consumption."""

from __future__ import annotations

import json
import os
import threading
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

SCHEMA_VERSION = 1
LINK_MAX_AGE = timedelta(hours=1)
RETENTION_AGE = timedelta(days=7)
RETENTION_BYTES = 50 * 1024 * 1024
_PRUNE_LOCK = threading.Lock()
_ACTIVE_LOCK = threading.Lock()
_ACTIVE_TRACES: set[Path] = set()
_EVENT_FIELDS = {
  "call_started": {"tool", "call_id"},
  "call_finished": {"call_id", "outcome", "duration_ms", "error_category"},
  "agent_session": {"agent"},
}
_TOOLS = {
  "gdb_run", "gef_run", "gef_session_open", "gef_session_attach",
  "gef_session_close", "gef_session_list", "gef_session_state",
  "gef_search_commands", "gef_command_detail", "gef_interrupt",
}
_AGENTS = {
  "opencode", "claude-code", "codex", "antigravity-cli",
  "cursor", "gemini-cli", "claude",
}
_OUTCOMES = {"ok", "command-error", "timeout", "error", "denied", "allowed"}


def history_enabled(value: str | None = None) -> bool:
  if value is None:
    value = os.environ.get("GEF_MCP_TRACE", "")
  return value.strip().lower() in {"1", "true", "yes", "on"}


class Trace:
  """Append-only, opt-in JSONL history for one server process."""

  def __init__(
    self,
    home: Path,
    server_id: str | None = None,
    agent: str | None = None,
    *,
    enabled: bool | None = None,
    now: Callable[[], datetime] | None = None,
  ) -> None:
    self._home = Path(home)
    self._enabled = history_enabled() if enabled is None else enabled
    self._now = now or (lambda: datetime.now(UTC))
    # Caller/session identifiers are intentionally not persisted.
    self._server_id = uuid.uuid4().hex[:12]
    self._agent = agent if agent is not None else os.environ.get("GEF_MCP_AGENT")
    if self._agent not in _AGENTS:
      self._agent = None
    self._path = self._home / "sessions" / f"{self._server_id}.jsonl"
    self._lock = threading.Lock()
    self._handle = None
    self._dropped = 0
    self._call_ids: dict[str, str] = {}

  @property
  def server_id(self) -> str:
    return self._server_id

  @property
  def path(self) -> Path:
    return self._path

  @property
  def enabled(self) -> bool:
    return self._enabled

  @property
  def dropped(self) -> int:
    """Records lost or refused since this Trace was created."""
    return self._dropped

  def record(self, event: str, **fields) -> None:
    """Append one allowlisted event; a write failure never raises."""
    if not self._enabled:
      return
    allowed = _EVENT_FIELDS.get(event)
    if allowed is None:
      return
    clean = {key: value for key, value in fields.items() if key in allowed}
    if event == "call_started":
      if clean.get("tool") not in _TOOLS:
        self._dropped += 1
        return
      clean.setdefault("call_id", uuid.uuid4().hex)
    elif event == "call_finished":
      clean.setdefault("call_id", uuid.uuid4().hex)
      if clean.get("outcome") not in _OUTCOMES:
        clean["outcome"] = "error"
      try:
        duration = int(clean.get("duration_ms", 0))
      except (TypeError, ValueError):
        duration = 0
      clean["duration_ms"] = max(0, min(duration, 86_400_000))
      clean["error_category"] = _safe_error_category(clean.get("error_category"))
    elif event == "agent_session" and clean.get("agent") not in _AGENTS:
      self._dropped += 1
      return
    entry = {
      "v": SCHEMA_VERSION,
      "ts": self._now().astimezone(UTC).isoformat(),
      "server": self._server_id,
      "agent": self._agent,
      "event": event,
    }
    entry.update(clean)
    try:
      line = json.dumps(entry, separators=(",", ":"))
    except (TypeError, ValueError):
      self._dropped += 1
      return
    with self._lock:
      try:
        if self._handle is None:
          with _history_file_lock(self._home):
            _removed, retention_error = prune_history(self._home, now=self._now())
            if retention_error is not None:
              self._dropped += 1
              return
            self._path.parent.mkdir(parents=True, exist_ok=True)
            if self._path.is_symlink():
              self._dropped += 1
              return
            self._handle = self._path.open("a", encoding="utf-8")
            with _ACTIVE_LOCK:
              _ACTIVE_TRACES.add(self._path.resolve())
            _lock_trace_handle(self._handle)
            try:
              self._path.chmod(0o600)
            except OSError:
              pass
        self._handle.write(line + "\n")
        self._handle.flush()
      except OSError:
        self._dropped += 1
        self._close()

  def call_started(self, call_id: str, tool: str, arguments: object) -> None:
    # Correlation values and user-supplied arguments never enter persistent history.
    if not self._enabled:
      return
    opaque = uuid.uuid4().hex
    with self._lock:
      self._call_ids[call_id] = opaque
    self.record("call_started", call_id=opaque, tool=tool)

  def call_finished(
    self,
    call_id: str,
    outcome: str,
    duration_ms: int,
    error: str | None = None,
  ) -> None:
    if not self._enabled:
      return
    with self._lock:
      opaque = self._call_ids.pop(call_id, None) or uuid.uuid4().hex
    self.record(
      "call_finished",
      call_id=opaque,
      outcome=outcome,
      duration_ms=duration_ms,
      error_category=error,
    )

  def close(self) -> None:
    with self._lock:
      self._close()

  def _close(self) -> None:
    if self._handle is None:
      self._call_ids.clear()
      return
    _unlock_trace_handle(self._handle)
    try:
      self._handle.close()
    except OSError:
      pass
    self._handle = None
    with _ACTIVE_LOCK:
      _ACTIVE_TRACES.discard(self._path.resolve())
    self._call_ids.clear()


def is_active_trace(path: Path) -> bool:
  with _ACTIVE_LOCK:
    resolved = Path(path).resolve()
    if resolved in _ACTIVE_TRACES:
      return True
  # A separate server process may hold the same file open. On POSIX, an
  # exclusive non-blocking advisory lock distinguishes it without reading it.
  try:
    with resolved.open("a+", encoding="utf-8") as handle:
      if os.name == "nt":
        import msvcrt

        handle.seek(0)
        try:
          msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
          return True
        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
      else:
        import fcntl

        try:
          fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
          return True
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
  except OSError:
    return True
  return False


def _lock_trace_handle(handle) -> None:
  if os.name == "nt":
    import msvcrt

    handle.seek(0)
    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
  else:
    import fcntl

    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock_trace_handle(handle) -> None:
  if os.name == "nt":
    import msvcrt

    handle.seek(0)
    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
  else:
    import fcntl

    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _safe_error_category(error: object) -> str | None:
  if error is None:
    return None
  value = str(error).lower()
  for category, tokens in {
    "timeout": ("timeout", "timed out"),
    "connection": ("connection", "socket", "broken pipe"),
    "permission": ("permission", "denied", "unauthorized"),
    "invalid-input": ("invalid", "unknown command", "bad argument"),
  }.items():
    if any(token in value for token in tokens):
      return category
  return "other"


def prune_history(home: Path, now: datetime | None = None) -> tuple[int, str | None]:
  """Prune only recognized, closed current-format traces under age/size limits."""
  with _PRUNE_LOCK:
    return _prune_history_locked(home, now)


def _prune_history_locked(home: Path, now: datetime | None = None) -> tuple[int, str | None]:
  directory = Path(home) / "sessions"
  current = now or datetime.now(UTC)
  try:
    files = []
    for path in directory.iterdir():
      if (
        path.name.endswith(".jsonl")
        and not path.is_symlink()
        and path.is_file()
        and _recognized_trace(path)
      ):
        files.append(path)
  except FileNotFoundError:
    return 0, None
  except OSError:
    return 0, "history directory is unavailable; recording was skipped"
  files.sort(key=lambda path: path.lstat().st_mtime)
  total = sum(path.lstat().st_size for path in files)
  removed = 0
  for path in files:
    try:
      metadata = path.lstat()
      if path.is_symlink() or not path.is_file() or metadata.st_mtime > current.timestamp():
        continue
      age = current.timestamp() - metadata.st_mtime
      if age > RETENTION_AGE.total_seconds() or total > RETENTION_BYTES:
        size = metadata.st_size
        path.unlink()
        total -= size
        removed += 1
    except OSError:
      return removed, "history retention could not be enforced; recording was skipped"
  if total > RETENTION_BYTES:
    return removed, "history exceeds 50 MiB and cannot be safely pruned"
  return removed, None


class _history_file_lock:
  """Small cross-process advisory lock for pruning and trace initialization."""

  def __init__(self, home: Path) -> None:
    self.path = Path(home) / "sessions" / ".retention.lock"
    self.handle = None

  def __enter__(self):
    self.path.parent.mkdir(parents=True, exist_ok=True)
    if self.path.is_symlink():
      raise OSError("history lock path must not be a symlink")
    self.handle = self.path.open("a+")
    os.chmod(self.path, 0o600)
    if os.name == "nt":
      import msvcrt

      self.handle.seek(0)
      msvcrt.locking(self.handle.fileno(), msvcrt.LK_LOCK, 1)
    else:
      import fcntl

      fcntl.flock(self.handle.fileno(), fcntl.LOCK_EX)
    return self

  def __exit__(self, *_exc):
    if self.handle is not None:
      if os.name == "nt":
        import msvcrt

        self.handle.seek(0)
        msvcrt.locking(self.handle.fileno(), msvcrt.LK_UNLCK, 1)
      else:
        import fcntl

        fcntl.flock(self.handle.fileno(), fcntl.LOCK_UN)
      self.handle.close()


def _recognized_trace(path: Path) -> bool:
  try:
    with path.open(encoding="utf-8") as handle:
      entry = json.loads(handle.readline())
    return (
      isinstance(entry, dict)
      and entry.get("v") == SCHEMA_VERSION
      and entry.get("event") in _EVENT_FIELDS
    )
  except (OSError, UnicodeError, ValueError):
    return False


def consume_hook_links(trace: Trace, home: Path) -> int:
  """Consume recent link files, retaining only an allowed agent label."""
  if not trace.enabled:
    return 0
  directory = Path(home) / "hooks"
  try:
    links = sorted(directory.glob("*.json"))
  except OSError:
    return 0
  now = datetime.now(UTC)
  recorded = 0
  for path in links:
    try:
      data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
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
      trace.record("agent_session", agent=agent)
      recorded += 1
    _unlink(path)
  return recorded


def _parse_ts(raw: object) -> datetime | None:
  if not isinstance(raw, str):
    return None
  try:
    ts = datetime.fromisoformat(raw)
  except ValueError:
    return None
  if ts.tzinfo is None:
    ts = ts.replace(tzinfo=UTC)
  return ts


def _unlink(path: Path) -> None:
  try:
    path.unlink(missing_ok=True)
  except OSError:
    pass
