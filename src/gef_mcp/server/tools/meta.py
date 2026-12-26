"""Meta tools: session state, catalog search, command detail, and the two runners.

Every response is an envelope — session state, payload, hints, truncation flag.
A denial is returned as data rather than raised, so the model can read why.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Any

from gef_mcp.agent.runner import error_line_in_output
from gef_mcp.server import output, policy
from gef_mcp.server.catalog import Catalog, CatalogEntry
from gef_mcp.server.client import AgentError
from gef_mcp.server.sessions import Session, SessionManager
from gef_mcp.server.trace import Trace

_SEVERITY = {
  policy.READ: 0,
  policy.FS_WRITE: 1,
  policy.MUTATE: 2,
  policy.PROCESS: 3,
  policy.HOST: 4,
}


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

  # -- helpers -----------------------------------------------------------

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
      return None, output.envelope(
        state={},
        payload={
          "error": {
            "code": "no-session",
            "message": (
              "no current session; call gef_session_open (owned session) "
              "or gef_session_attach (a human's mcp-serve) first"
            ),
          }
        },
        hints=["open or attach a session, then retry"],
      )

  def _state(self, session: Session) -> dict:
    return session.client.request("state")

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

  def _cancel(self, session: Session) -> None:
    try:
      session.client.request("cancel", {}, timeout=self._timeout_grace + 2.0)
    except Exception:
      pass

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
      return self._fail(
        session, state, tool, {"command": command}, "timeout", message, trace=False
      )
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
    payload = {
      "ok": ok,
      "status": "success" if ok else "command-error",
      "error": error,
      "output": capped["text"],
      "bytes": capped["bytes"],
      "total_bytes": capped["total_bytes"],
    }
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
    return output.envelope(
      state={}, payload={"cancelled": bool(result.get("cancelled"))}, hints=[]
    )

  # -- tools -------------------------------------------------------------

  def session_open(
    self, program: str | None = None, args: list[str] | None = None
  ) -> dict:
    """Start an owned session against the managed GEF instance."""
    session = self._mgr.create_owned(program=program, args=args)
    state = self._state(session)
    return output.envelope(
      state=state,
      payload={"session": session.id, "kind": session.kind},
      hints=[],
    )

  def session_attach(self, socket_path: str, token: str) -> dict:
    """Attach to an agent a human started in their own GDB."""
    session = self._mgr.attach_remote(socket_path, token)
    state = self._state(session)
    return output.envelope(
      state=state,
      payload={"session": session.id, "kind": session.kind},
      hints=[],
    )

  def session_list(self) -> dict:
    sessions = [{"id": s.id, "kind": s.kind} for s in self._mgr.sessions()]
    return output.envelope(state={}, payload={"sessions": sessions}, hints=[])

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
    return output.envelope(state=state, payload=state, hints=[])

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
    results = []
    truncated = False
    for entry in page["items"]:
      payload = asdict(entry)
      truncated = _cap_entry_fields(payload) or truncated
      results.append(payload)

    unavailable = []
    for entry, reason in grouped["unavailable"]:
      payload = asdict(entry)
      payload["unavailable_reason"] = reason
      truncated = _cap_entry_fields(payload) or truncated
      unavailable.append(payload)

    hints = []
    if grouped["unavailable_total"]:
      hints.append(
        f"{grouped['unavailable_total']} relevant command(s) cannot run in "
        "the current session state; see unavailable[].unavailable_reason"
      )
    return output.envelope(
      state=state,
      payload={
        "query": query,
        "results": results,
        "unavailable": unavailable,
        "unavailable_total": grouped["unavailable_total"],
        "offset": page["offset"],
        "limit": page["limit"],
        "total": page["total"],
        "has_more": page["has_more"],
      },
      hints=hints,
      truncated=truncated,
    )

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
        payload={"error": "unknown command", "name": name},
        hints=[],
      )
    payload = asdict(entry)
    truncated = _cap_entry_fields(payload)
    return output.envelope(state=state, payload=payload, hints=[], truncated=truncated)

  def _confine(self, command: str) -> str | None:
    """Keep fs-write arguments inside the declared artifacts root."""
    root = self._artifacts_root
    if root is None:
      return "fs-write needs an artifacts root; set GEF_MCP_ARTIFACTS"
    root = root.resolve()
    for token in command.split():
      if token.startswith("-"):
        continue
      if "/" not in token and not token.startswith("~"):
        continue
      candidate = Path(token).expanduser()
      if not candidate.is_absolute():
        candidate = root / candidate
      resolved = candidate.resolve()
      if resolved != root and root not in resolved.parents:
        return f"path {token} is outside the artifacts root {root}"
    return None

  def gef_run(
    self,
    command: str,
    allow_mutation: bool = False,
    timeout: float | None = None,
    session: str | None = None,
  ) -> dict:
    sess, err = self._need_session("gef_run", {"command": command}, session)
    if err is not None:
      return err
    state = self._state(sess)
    catalog, error = self._catalog_or_error(sess, state)
    if error is not None:
      return error

    entry = _resolve_entry(catalog, command)
    verb_class = policy.classify_gdb_command(command)
    if entry is None:
      if verb_class is None:
        return self._deny(
          sess,
          state,
          "gef_run",
          {"command": command},
          "denied",
          "not a known GEF command and not an allowlisted GDB verb; "
          "use gef_search_commands to find the right command",
        )
      classification = verb_class
    else:
      classification = _most_severe(entry.policy_class, verb_class)

    try:
      policy.check(
        classification, granted=sess.capabilities, allow_mutation=allow_mutation
      )
    except policy.PolicyError as exc:
      return self._deny(
        sess, state, "gef_run", {"command": command}, exc.code, exc.message
      )

    if classification == policy.FS_WRITE:
      problem = self._confine(command)
      if problem is not None:
        return self._deny(sess, state, "gef_run", {"command": command}, "path", problem)

    params: dict[str, Any] = {"command": command}
    effective = timeout
    if effective is None and entry is not None:
      effective = entry.preconditions.get("timeout")
    params["timeout"] = float(effective if effective else self._default_timeout)
    return self._run(sess, state, "gef_run", command, params, classification)

  def gdb_run(
    self, command: str, allow_mutation: bool = False, session: str | None = None
  ) -> dict:
    sess, err = self._need_session("gdb_run", {"command": command}, session)
    if err is not None:
      return err
    state = self._state(sess)
    classification = policy.classify_gdb_command(command)
    if classification is None:
      return self._deny(
        sess,
        state,
        "gdb_run",
        {"command": command},
        "denied",
        "unrecognised GDB command; search the GEF catalog instead",
      )
    try:
      policy.check(
        classification, granted=sess.capabilities, allow_mutation=allow_mutation
      )
    except policy.PolicyError as exc:
      return self._deny(
        sess, state, "gdb_run", {"command": command}, exc.code, exc.message
      )
    return self._run(
      sess,
      state,
      "gdb_run",
      command,
      {"command": command, "timeout": self._default_timeout},
      classification,
    )
