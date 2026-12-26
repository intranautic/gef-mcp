"""Meta tools: session state, catalog search, command detail, and the two runners.

Every response is an envelope — session state, payload, hints, truncation flag.
A denial is returned as data rather than raised, so the model can read why.
"""

from __future__ import annotations

import importlib.metadata
import json
import re
import time
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Any

from gef_mcp.agent.runner import error_line_in_output
from gef_mcp.server import output, policy, provision
from gef_mcp.server.catalog import (
  Catalog,
  CatalogEntry,
  blocker_reason,
  next_state_change,
)
from gef_mcp.server.client import AgentError
from gef_mcp.server.provision import ProvisionError
from gef_mcp.server.sessions import Session, SessionError, SessionManager
from gef_mcp.server.trace import Trace

_SEVERITY = {
  policy.READ: 0,
  policy.FS_WRITE: 1,
  policy.MUTATE: 2,
  policy.PROCESS: 3,
  policy.HOST: 4,
}

# An explicit timeout is clamped into this ceiling: anything above it would
# schedule the cancellation timer days after the call.
_TIMEOUT_MAX = 3600.0
# How much of an unknown (unvalidated) session id is echoed back in errors.
_SESSION_ID_ECHO_LIMIT = 40


def _most_severe(*classes: str | None) -> str:
  best = policy.READ
  for candidate in classes:
    if candidate is None:
      continue
    if _SEVERITY.get(candidate, 5) > _SEVERITY.get(best, 5):
      best = candidate
  return best


def _resolve_entry(catalog: Catalog, command: str) -> CatalogEntry | None:
  """Longest catalog name that prefixes the command line, so subcommands match."""
  tokens = command.split()
  for size in range(len(tokens), 0, -1):
    entry = catalog.get(" ".join(tokens[:size]))
    if entry is not None:
      return entry
  return None


_FIELD_CAP = 2000


def _elapsed_ms(started: float) -> int:
  return int((time.monotonic() - started) * 1000)


def _cap_entry_fields(payload: dict) -> bool:
  """Keep one entry's prose bounded; returns True if anything was clipped."""
  truncated = False
  for field in ("doc", "syntax", "note", "example"):
    value = payload.get(field)
    if isinstance(value, str) and len(value.encode("utf-8")) > _FIELD_CAP:
      payload[field] = output.cap(value, _FIELD_CAP)["text"]
      truncated = True
  return truncated


_DOC_SECTION = re.compile(r"^(?:Syntax|Example|Note|Aliases):\s*$", re.MULTILINE)


def _prune_doc_fields(payload: dict) -> None:
  """Strip ANSI from prose and drop doc text that repeats other fields.

  GEF docs embed Syntax/Example/Note sections that the catalog already
  carries as dedicated fields, so the duplication is pure token cost.
  Doc prose that adds real information keeps only its narrative part.
  """
  for field in ("doc", "syntax", "example", "note"):
    value = payload.get(field)
    if isinstance(value, str):
      payload[field] = output.strip_ansi(value)
  doc = payload.get("doc")
  if not isinstance(doc, str) or not doc:
    return
  prose = _DOC_SECTION.split(doc, 1)[0].rstrip()
  summary = (payload.get("summary") or "").strip()
  if not prose or prose == summary:
    payload.pop("doc", None)
  else:
    payload["doc"] = prose + "\n"


def _slim_preconditions(pre: dict) -> dict:
  """Keep only the constraints that actually apply; defaults cost tokens."""
  return {key: value for key, value in pre.items() if value}


_SEARCH_FIELDS = ("name", "aliases", "category", "summary", "policy_class")


def _slim_entry(payload: dict, *, blocked: bool) -> dict:
  """Reduce one catalog entry to what a search reader needs.

  Search is for discovery; schema, preconditions and full prose live one
  call away in command_detail, so repeating them per result multiplies the
  cost of every query. Empty optional fields are omitted outright.
  """
  slim = {key: payload[key] for key in _SEARCH_FIELDS if payload.get(key)}
  if blocked:
    if payload.get("unavailable_reason"):
      slim["unavailable_reason"] = payload["unavailable_reason"]
    if payload.get("next_state_change"):
      slim["next_state_change"] = payload["next_state_change"]
  return slim


def _safe_reason(exc: BaseException) -> str:
  """Sanitized one-line summary of an exception, safe to echo to the model.

  Startup failures embed gdb output, socket paths and tokens; every
  path-like or assignment-looking token is dropped, leaving the class
  name and whatever harmless words remain.
  """
  summary = type(exc).__name__
  text = " ".join(str(exc).split())
  fragments = [
    token
    for token in text.split(" ")
    if token and "/" not in token and "\\" not in token and "=" not in token
  ]
  if fragments:
    summary = f"{summary}: {' '.join(fragments)}"
  return summary


class Tools:
  def __init__(
    self,
    mgr: SessionManager,
    *,
    max_bytes: int = output.DEFAULT_MAX_BYTES,
    audit: policy.AuditLog | None = None,
    artifacts_root: Path | None = None,
    default_timeout: float = 120.0,
    timeout_grace: float = 5.0,
    trace: Trace | None = None,
  ) -> None:
    self._mgr = mgr
    self._max_bytes = max_bytes
    self._audit = audit if audit is not None else policy.AuditLog()
    self._trace = trace
    self._artifacts_root = Path(artifacts_root) if artifacts_root is not None else None
    self._default_timeout = default_timeout
    self._timeout_grace = timeout_grace
    self._catalogs: dict[str, tuple[Any, Catalog]] = {}
    self._state_digests: dict[str, str] = {}
    self._server_version: str | None = None

  # -- helpers -----------------------------------------------------------

  def _version(self) -> str:
    """The version of the code running in THIS server process.

    Agent-side state is computed inside the human's GDB process and can look
    fresh while this server runs stale code; session_state surfaces the
    server version so the mismatch is visible.
    """
    if self._server_version is None:
      try:
        self._server_version = importlib.metadata.version("gef-mcp")
      except Exception:  # noqa: BLE001 - any metadata failure means "unknown"
        self._server_version = "unknown"
    return self._server_version

  def _gef_commit(self) -> str | None:
    """The managed GEF commit from gef.lock, or None when there is no home.

    Remote sessions (a human's mcp-serve) have no managed home here, so the
    field is simply absent instead of guessed.
    """
    home = getattr(self._mgr, "home", None)
    if home is None:
      return None
    lock = provision.read_lock(Path(home))
    if not lock:
      return None
    commit = lock.get("commit")
    return str(commit) if commit else None

  def dispatch(self, name: str, *args, **kwargs) -> dict:
    """Call one tool method; an unexpected bug answers as data, never crashes.

    Known failures (denials, session errors, command errors) are envelopes by
    design; this catches what falls through them — a defect in our own code —
    so the MCP layer never replaces the answer with a bare "Error executing
    tool". The reason is scrubbed like _safe_reason, never raw paths/tokens.
    """
    try:
      return getattr(self, name)(*args, **kwargs)
    except Exception as exc:  # noqa: BLE001 - an unexpected bug is still answered
      return self._internal_error(name, exc)

  def _internal_error(self, tool: str, exc: BaseException) -> dict:
    if self._trace is not None:
      call_id = uuid.uuid4().hex
      self._trace.call_started(call_id, tool, "")
      self._trace.call_finished(
        call_id, "error", 0, f"internal-error: {_safe_reason(exc)}"
      )
    return output.envelope(
      state={},
      payload={
        "error": {
          "code": "internal-error",
          "message": f"{tool} failed unexpectedly ({_safe_reason(exc)})",
        }
      },
      hints=[
        (
          "retry the call once; if it fails again run gef-mcp doctor to "
          "check the installation and report the trace id"
        )
      ],
    )

  def _session(self, session_id: str | None) -> Session:
    return self._mgr.get(session_id)

  def _need_session(
    self, tool: str, arguments: dict, session_id: str | None
  ) -> tuple[Session | None, dict | None]:
    """Return ``(session, None)`` or ``(None, teaching_error_envelope)``.

    A missing or unknown session is an answer, not a crash: the model gets
    the state change that fixes it, and the call is traced as an error
    instead of escaping as an MCP UnexpectedToolError.
    """
    try:
      return self._session(session_id), None
    except KeyError:
      if self._trace is not None:
        call_id = uuid.uuid4().hex
        self._trace.call_started(call_id, tool, str(arguments))
        self._trace.call_finished(call_id, "error", 0, "no current session")
      if session_id is not None:
        # the id is unvalidated input; cap the echo so a hostile 5000-char
        # id cannot bloat every tool's error message
        shown = session_id[:_SESSION_ID_ECHO_LIMIT]
        if len(session_id) > _SESSION_ID_ECHO_LIMIT:
          shown += "...[truncated]"
        message = (
          f"session {shown!r} is unknown or not running; call "
          "gef_session_list to see the open sessions, then pass a listed id "
          "or drop the session argument to use the current one"
        )
        hint = "check gef_session_list for the open session ids"
      else:
        message = (
          "no current session; call gef_session_open (owned session) "
          "or gef_session_attach (a human's mcp-serve) first"
        )
        hint = "open or attach a session, then retry"
      return None, output.envelope(
        state={},
        payload={"error": {"code": "no-session", "message": message}},
        hints=[hint],
      )

  def _state(self, session: Session) -> dict:
    state = session.client.request("state")
    # Version identity rides with every state block so stale server/agent
    # mismatches are visible to the model in the same place it reads mode
    # and target context, not only in explicit session_state calls.
    state["server_version"] = self._version()
    commit = self._gef_commit()
    if commit is not None:
      state["gef_commit"] = commit
    return state

  def _finalize_state_echo(self, session: Session, envelope: dict) -> dict:
    """Echo the state block only when it changed since the last response.

    Every envelope carries the session state so the model can see mode,
    target and register context, but unchanged state repeated on every
    search/run call is pure token cost. A digest per session replaces a
    repeat with a small marker; any change re-sends the full block.
    State-reporting tools (open/attach/state/close) bypass this.
    """
    state = envelope.get("session")
    if not isinstance(state, dict):
      return envelope
    digest = json.dumps(state, sort_keys=True, default=str)
    if self._state_digests.get(session.id) == digest:
      envelope["session"] = {"id": session.id, "state_unchanged": True}
    else:
      self._state_digests[session.id] = digest
    return envelope

  def _catalog(self, session: Session) -> Catalog:
    """Re-introspect only when the agent reports a different registry."""
    version = session.client.request("catalog_version") or {}
    digest = version.get("digest")
    cached = self._catalogs.get(session.id)
    if cached is not None and digest is not None and cached[0] == digest:
      return cached[1]

    entries = session.client.request("introspect").get("entries") or []
    catalog = Catalog.from_entries(entries)
    self._catalogs[session.id] = (digest, catalog)
    return catalog

  def _catalog_or_error(self, session: Session, state: dict):
    """Return ``(catalog, None)`` or ``(None, error_envelope)``."""
    try:
      return self._catalog(session), None
    except AgentError as exc:
      return None, output.envelope(
        state=state,
        payload={"error": {"code": exc.code, "message": exc.message}},
        hints=[],
      )

  def _fail(
    self,
    session: Session,
    state: dict,
    tool: str,
    arguments: dict,
    code: str,
    message: str,
    outcome: str = "error",
    *,
    trace: bool = True,
  ) -> dict:
    if trace and self._trace is not None:
      # Failures outside _run's lifecycle (denials, session errors) record
      # their own started/finished pair; _run passes trace=False because it
      # traces the whole call itself.
      cid = uuid.uuid4().hex
      self._trace.call_started(cid, tool, arguments)
      self._trace.call_finished(cid, outcome, 0, message)
    self._audit.record(session.id, tool, arguments, outcome)
    return output.envelope(
      state=state,
      payload={"error": {"code": code, "message": message}},
      hints=[],
    )

  def _deny(
    self,
    session: Session,
    state: dict,
    tool: str,
    arguments: dict,
    code: str,
    message: str,
  ) -> dict:
    return self._fail(session, state, tool, arguments, code, message, outcome="denied")

  def _checked_timeout(
    self, session: Session, state: dict, tool: str, command: str, timeout: Any
  ) -> tuple[float | None, dict | None]:
    """Return ``(timeout, None)`` or ``(None, denial_envelope)``.

    A non-positive timeout would be dispatched as a zero-length (or negative)
    client timeout: the socket gives up instantly and the model sees a
    misleading 'connection' error instead of the real problem, so such values
    are denied with the valid range. An over-large timeout would schedule the
    cancellation timer days out, so it is clamped to _TIMEOUT_MAX.
    """
    if timeout is None:
      return None, None
    numeric = (
      isinstance(timeout, (int, float)) and not isinstance(timeout, bool)
    )
    if not numeric or not float(timeout) > 0:
      return None, self._deny(
        session,
        state,
        tool,
        {"command": command, "timeout": timeout},
        "invalid-argument",
        f"timeout must be a number of seconds in (0, {int(_TIMEOUT_MAX)}] "
        f"(got {timeout!r}); omit the timeout to use the per-command default",
      )
    value = min(float(timeout), _TIMEOUT_MAX)
    return value, None

  def _cancel(self, session: Session) -> None:
    try:
      session.client.request("cancel", {}, timeout=self._timeout_grace + 2.0)
    except Exception:
      pass

  def _start_failure(
    self, tool: str, code: str, exc: BaseException, message: str, hints: list
  ) -> dict:
    """A session could not start: answer as data, like _need_session.

    The exception itself never reaches the model: its text can embed gdb
    output, absolute paths and socket tokens, so only the class name and a
    scrubbed fragment survive.
    """
    if self._trace is not None:
      call_id = uuid.uuid4().hex
      self._trace.call_started(call_id, tool, "")
      self._trace.call_finished(call_id, "error", 0, f"{code}: {_safe_reason(exc)}")
    return output.envelope(
      state={},
      payload={
        "error": {
          "code": code,
          "message": f"{message} ({_safe_reason(exc)})",
        }
      },
      hints=hints,
    )

  def _run(
    self,
    session: Session,
    state: dict,
    tool: str,
    command: str,
    params: dict,
    classification: str,
  ) -> dict:
    call_id = uuid.uuid4().hex
    started = time.monotonic()
    if self._trace is not None:
      self._trace.call_started(call_id, tool, params.get("command", ""))
    effective = float(params.get("timeout", self._default_timeout))
    try:
      result = session.client.request(
        "command", params, timeout=effective + self._timeout_grace
      )
    except TimeoutError:
      message = f"command did not return within {effective:.0f}s and was cancelled"
      if self._trace is not None:
        self._trace.call_finished(call_id, "timeout", _elapsed_ms(started), message)
      self._cancel(session)
      envelope = self._fail(
        session, state, tool, {"command": command}, "timeout", message, trace=False
      )
      envelope["data"]["cancelled"] = True
      return envelope
    except AgentError as exc:
      if exc.code == "timeout":
        if self._trace is not None:
          self._trace.call_finished(
            call_id, "timeout", _elapsed_ms(started), exc.message
          )
        return self._fail(
          session,
          state,
          tool,
          {"command": command},
          "timeout",
          exc.message,
          trace=False,
        )
      if self._trace is not None:
        self._trace.call_finished(call_id, "error", _elapsed_ms(started), exc.message)
      return self._fail(
        session,
        state,
        tool,
        {"command": command},
        exc.code,
        exc.message,
        trace=False,
      )
    except OSError as exc:
      if self._trace is not None:
        self._trace.call_finished(call_id, "error", _elapsed_ms(started), str(exc))
      return self._fail(
        session,
        state,
        tool,
        {"command": command},
        "connection",
        str(exc),
        trace=False,
      )

    if classification != policy.READ:
      self._audit.record(session.id, tool, {"command": command}, "allowed")
    capped = output.cap(result.get("output", ""), self._max_bytes)
    ok = bool(result.get("ok"))
    error = result.get("error")
    if ok:
      # an agent that did not raise (older shim, GDB's print-and-continue
      # failures) must not turn a failed command into ok:true
      line = error_line_in_output(capped["text"])
      if line is not None:
        ok, error = False, line
    payload = {"ok": ok, "output": capped["text"], "bytes": capped["bytes"]}
    if result.get("cancelled"):
      # interrupted (agent cancel / SIGINT): never indistinguishable from
      # a successful or merely failed command
      payload["status"] = "cancelled"
      payload["cancelled"] = True
    elif not ok:
      # failures keep the outcome class and the error; successes carry none
      # of that redundancy (ok already says it, error would be null)
      payload["status"] = "command-error"
      payload["error"] = error
    if capped["truncated"]:
      payload["total_bytes"] = capped["total_bytes"]
    hints = (
      []
      if ok
      else [
        "the command reported an error; do not assume the requested effect "
        "happened - check error/output, then search for the right command "
        "or session state"
      ]
    )
    if not ok and "Cannot insert breakpoint" in f"{error}\n{capped['text']}":
      hints.append(
        "a breakpoint could not be inserted (often a PIE file offset used as "
        "an absolute address); delete or disable it, or break at the "
        "relocated address after starti, then retry - a stale breakpoint "
        "aborts later resume commands"
      )
    if self._trace is not None:
      self._trace.call_finished(
        call_id, "ok" if ok else "command-error", _elapsed_ms(started), error
      )
    return output.envelope(
      state=state, payload=payload, hints=hints, truncated=capped["truncated"]
    )

  def interrupt(self, session: str | None = None) -> dict:
    """Cancel whatever the agent is doing. Works while its main thread is blocked."""
    sess, err = self._need_session("gef_interrupt", {}, session)
    if err is not None:
      return err
    try:
      result = sess.client.request("cancel", {}, timeout=self._timeout_grace + 2.0)
    except (AgentError, OSError, TimeoutError) as exc:
      return self._fail(sess, {}, "gef_interrupt", {}, "interrupt", str(exc))
    # A free-running inferior keeps executing after the agent command is
    # cancelled; try to stop it too. Best effort: an agent with no target
    # (or an interrupted one that answers nothing) just yields ok:false.
    halt_requested = False
    try:
      halt = sess.client.request(
        "command",
        {"command": "interrupt", "timeout": self._timeout_grace},
        timeout=self._timeout_grace + 2.0,
      )
      halt_requested = True
      halted = bool(halt.get("ok"))
    except (AgentError, OSError, TimeoutError):
      halted = False
    return output.envelope(
      state={},
      payload={
        "cancelled": bool(result.get("cancelled")),
        "halt_requested": halt_requested,
        "halted": halted,
      },
      hints=[],
    )

  # -- tools -------------------------------------------------------------

  def session_open(
    self, program: str | None = None, args: list[str] | None = None
  ) -> dict:
    """Start an owned session against the managed GEF instance."""
    target = f" for {program}" if program else ""
    try:
      session = self._mgr.create_owned(program=program, args=args)
    except SessionError as exc:
      hints = [
        (
          "run gef-mcp doctor to verify the managed GEF installation, fix "
          "the cause, then retry gef_session_open"
        )
      ]
      scrubbed = _safe_reason(exc)
      if "exited with code" in scrubbed:
        hints.append(
          "the program may not be executable or its interpreter is missing - "
          "check the executable bit (chmod +x) and the shebang line, then retry"
        )
      return self._start_failure(
        "gef_session_open",
        "session-start-failed",
        exc,
        f"the owned gdb session{target} could not be started; check that gdb "
        "is installed and on PATH, that the program path exists, and that no "
        "stale session lock is held, then retry",
        hints=hints,
      )
    except ProvisionError as exc:
      return self._start_failure(
        "gef_session_open",
        "provision-failed",
        exc,
        f"the managed GEF instance{target} could not be provisioned; run "
        "gef-mcp doctor to inspect the managed home and network access, "
        "then retry",
        hints=[
          (
            "gef-mcp doctor shows the managed home state; fix the cause, "
            "then retry gef_session_open"
          )
        ],
      )
    state = self._state(session)
    return output.envelope(
      state=state,
      payload={"session": session.id, "kind": session.kind},
      hints=[],
    )

  def session_attach(self, socket_path: str, token: str) -> dict:
    """Attach to an agent a human started in their own GDB."""
    try:
      session = self._mgr.attach_remote(socket_path, token)
    except AgentError as exc:
      return self._start_failure(
        "gef_session_attach",
        "attach-failed",
        exc,
        "the agent rejected the attach; the socket may be stale or the "
        "token wrong - ask the human for a fresh socket path and token "
        "from their mcp-serve output, then retry",
        hints=[
          (
            "verify the human's GDB still runs and re-read the socket path "
            "and token, then retry gef_session_attach"
          )
        ],
      )
    except OSError as exc:
      return self._start_failure(
        "gef_session_attach",
        "attach-failed",
        exc,
        "could not reach the agent socket; the human's GDB may have exited "
        "- confirm mcp-serve is still running, then retry with a fresh "
        "socket path and token",
        hints=[
          (
            "check that the human's GDB session is alive, then retry "
            "gef_session_attach"
          )
        ],
      )
    state = self._state(session)
    return output.envelope(
      state=state,
      payload={"session": session.id, "kind": session.kind},
      hints=[],
    )

  def session_list(self) -> dict:
    sessions = [{"id": s.id, "kind": s.kind} for s in self._mgr.sessions()]
    return output.envelope(
      state={}, payload={"sessions": sessions, "current": self._mgr.current}, hints=[]
    )

  def session_close(self, session: str | None = None) -> dict:
    sess, err = self._need_session("gef_session_close", {}, session)
    if err is not None:
      return err
    self._mgr.close(sess.id)
    return output.envelope(state={}, payload={"closed": sess.id}, hints=[])

  def session_state(self, session: str | None = None) -> dict:
    sess, err = self._need_session("gef_session_state", {}, session)
    if err is not None:
      return err
    state = self._state(sess)
    # The state block travels in `session`; duplicating it in `data` doubles
    # the cost of every explicit state query.
    return output.envelope(
      state=state,
      payload={"session": sess.id, "kind": sess.kind},
      hints=[],
    )

  def search_commands(
    self, query: str, limit: int = 10, offset: int = 0, session: str | None = None
  ) -> dict:
    sess, err = self._need_session("gef_search_commands", {"query": query}, session)
    if err is not None:
      return err
    state = self._state(sess)
    catalog, error = self._catalog_or_error(sess, state)
    if error is not None:
      return error

    grouped = catalog.search_grouped(
      query, state=state, limit=100_000, unavailable_limit=max(1, limit)
    )
    page = output.paginate(grouped["available"], offset=offset, limit=limit)
    results = [_slim_entry(asdict(entry), blocked=False) for entry in page["items"]]
    unavailable = []
    for entry, reason in grouped["unavailable"]:
      payload = asdict(entry)
      payload["unavailable_reason"] = reason
      action = next_state_change(entry, state)
      if action:
        payload["next_state_change"] = action
      unavailable.append(_slim_entry(payload, blocked=True))

    envelope = output.envelope(
      state=state,
      payload={
        "results": results,
        "unavailable": unavailable,
        "unavailable_total": grouped["unavailable_total"],
        "offset": page["offset"],
        "limit": page["limit"],
        "total": page["total"],
        "has_more": page["has_more"],
      },
      hints=[],
    )
    return self._finalize_state_echo(sess, envelope)

  def command_detail(self, name: str, session: str | None = None) -> dict:
    sess, err = self._need_session("gef_command_detail", {"name": name}, session)
    if err is not None:
      return err
    state = self._state(sess)
    catalog, error = self._catalog_or_error(sess, state)
    if error is not None:
      return error
    entry = catalog.get(name)
    if entry is None:
      return output.envelope(
        state=state,
        payload={
          "error": {
            "code": "unknown-command",
            "message": f"no GEF command named {name!r}; search the catalog instead",
          }
        },
        hints=[],
      )
    payload = asdict(entry)
    reason = blocker_reason(entry, state)
    if reason is not None:
      payload["unavailable_reason"] = reason
      action = next_state_change(entry, state)
      if action:
        payload["next_state_change"] = action
    _prune_doc_fields(payload)
    payload["preconditions"] = _slim_preconditions(payload.get("preconditions") or {})
    truncated = _cap_entry_fields(payload)
    envelope = output.envelope(state=state, payload=payload, hints=[], truncated=truncated)
    return self._finalize_state_echo(sess, envelope)

  def _confine(self, command: str) -> tuple[str | None, str]:
    """Keep fs-write arguments inside the declared artifacts root.

    Returns ``(problem, command)``: a non-empty ``problem`` denies the call,
    otherwise ``command`` is what to dispatch. Every non-flag token is
    quote-stripped and resolved; a relative name is joined onto the root and
    rewritten to that absolute path, because GEF would otherwise resolve it
    against the gdb process CWD - outside the root. Quoted shapes
    ('"/abs/x"', '"~/x"', '"../../x"') are stripped before the check so the
    quotes cannot launder an absolute path past confinement.
    """
    root = self._artifacts_root
    if root is None:
      return "fs-write needs an artifacts root; set GEF_MCP_ARTIFACTS", command
    root = root.resolve()
    lines = []
    for line in command.splitlines():
      rebuilt = []
      for token in line.split():
        if token.startswith("-"):
          rebuilt.append(token)
          continue
        bare = token.strip("\"'")
        if not bare:
          rebuilt.append(token)
          continue
        candidate = Path(bare).expanduser()
        rewritten = False
        if not candidate.is_absolute():
          candidate = root / candidate
          rewritten = True
        resolved = candidate.resolve()
        if resolved != root and root not in resolved.parents:
          return f"path {token} is outside the artifacts root {root}", command
        rebuilt.append(str(resolved) if rewritten else token)
      lines.append(" ".join(rebuilt))
    return None, "\n".join(lines)

  def gef_run(
    self,
    command: str,
    allow_mutation: bool = False,
    timeout: float | None = None,
    session: str | None = None,
  ) -> dict:
    """Run one GEF command in the session.

    timeout: seconds before the call is cancelled; 0 < timeout <= 3600.
    Larger values are clamped to 3600 and non-positive values are denied
    with an invalid-argument error; omit it to use the command's default.
    """
    sess, err = self._need_session("gef_run", {"command": command}, session)
    if err is not None:
      return err
    state = self._state(sess)
    timeout, err = self._checked_timeout(sess, state, "gef_run", command, timeout)
    if err is not None:
      return err
    catalog, error = self._catalog_or_error(sess, state)
    if error is not None:
      return error

    # Every newline-separated line runs through gdb.execute, so each line
    # is classified separately and the whole call is gated on the worst
    # line - a read-only first line never launders a smuggled second one.
    lines = [line.strip() for line in command.splitlines() if line.strip()]
    classification = policy.READ
    for line in lines:
      line_class = policy.classify_gdb_command(line)
      entry = _resolve_entry(catalog, line)
      if entry is None and line_class is None:
        return self._deny(
          sess,
          state,
          "gef_run",
          {"command": command},
          "denied",
          "not a known GEF command and not an allowlisted GDB verb; "
          "use gef_search_commands to find the right command - send one "
          "command per call, every line is policy-checked separately",
        )
      if entry is not None:
        line_class = (
          entry.policy_class
          if line_class is None
          else _most_severe(entry.policy_class, line_class)
        )
      classification = _most_severe(classification, line_class)

    try:
      policy.check(
        classification, granted=sess.capabilities, allow_mutation=allow_mutation
      )
    except policy.PolicyError as exc:
      return self._deny(
        sess, state, "gef_run", {"command": command}, exc.code, exc.message
      )

    if classification == policy.FS_WRITE:
      problem, confined = self._confine(command)
      if problem is not None:
        return self._deny(sess, state, "gef_run", {"command": command}, "path", problem)
      command = confined

    params: dict[str, Any] = {"command": command}
    effective = timeout
    if effective is None and lines:
      first_entry = _resolve_entry(catalog, lines[0])
      if first_entry is not None:
        effective = first_entry.preconditions.get("timeout")
    params["timeout"] = min(
      float(effective if effective else self._default_timeout), _TIMEOUT_MAX
    )
    envelope = self._run(sess, state, "gef_run", command, params, classification)
    return self._finalize_state_echo(sess, envelope)

  def gdb_run(
    self,
    command: str,
    allow_mutation: bool = False,
    timeout: float | None = None,
    session: str | None = None,
  ) -> dict:
    """Run one GDB verb in the session.

    timeout: seconds before the call is cancelled; 0 < timeout <= 3600.
    Larger values are clamped to 3600 and non-positive values are denied
    with an invalid-argument error; omit it to use the server default.
    """
    sess, err = self._need_session("gdb_run", {"command": command}, session)
    if err is not None:
      return err
    state = self._state(sess)
    timeout, err = self._checked_timeout(sess, state, "gdb_run", command, timeout)
    if err is not None:
      return err
    # gdb.execute runs every newline-terminated line, so classify each line
    # and gate on the worst one: a read-only first line must never launder
    # a smuggled second line.
    classified = policy.classify_gdb_command_lines(command)
    if classified is None:
      return self._deny(
        sess,
        state,
        "gdb_run",
        {"command": command},
        "denied",
        "unrecognised GDB command; search the GEF catalog instead - send "
        "one command per call, every line is policy-checked separately",
      )
    classification, _line_classes = classified
    try:
      policy.check(
        classification, granted=sess.capabilities, allow_mutation=allow_mutation
      )
    except policy.PolicyError as exc:
      return self._deny(
        sess, state, "gdb_run", {"command": command}, exc.code, exc.message
      )
    envelope = self._run(
      sess,
      state,
      "gdb_run",
      command,
      {"command": command, "timeout": float(timeout if timeout else self._default_timeout)},
      classification,
    )
    return self._finalize_state_echo(sess, envelope)
