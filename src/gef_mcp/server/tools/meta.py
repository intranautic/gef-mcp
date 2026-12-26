"""Meta tools: session state, catalog search, command detail, and the two runners.

Every response is an envelope — session state, payload, hints, truncation flag.
A denial is returned as data rather than raised, so the model can read why.
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from gef_mcp.server import output, policy
from gef_mcp.server.catalog import Catalog
from gef_mcp.server.sessions import Session, SessionManager


class Tools:
    def __init__(self, mgr: SessionManager, *, max_bytes: int = output.DEFAULT_MAX_BYTES,
                 audit: policy.AuditLog | None = None) -> None:
        self._mgr = mgr
        self._max_bytes = max_bytes
        self._audit = audit if audit is not None else policy.AuditLog()
        self._catalogs: dict[str, tuple[int, Catalog]] = {}

    # -- helpers -----------------------------------------------------------

    def _session(self, session_id: str | None) -> Session:
        return self._mgr.get(session_id)

    def _state(self, session: Session) -> dict:
        return session.client.request("state")

    def _catalog(self, session: Session) -> Catalog:
        entries = session.client.request("introspect").get("entries") or []
        cached = self._catalogs.get(session.id)
        if cached is None or cached[0] != len(entries):
            self._catalogs[session.id] = (len(entries), Catalog.from_entries(entries))
        return self._catalogs[session.id][1]

    def _deny(self, session: Session, state: dict, tool: str, arguments: dict,
              code: str, message: str) -> dict:
        self._audit.record(session.id, tool, arguments, "denied")
        return output.envelope(
            state=state,
            payload={"error": {"code": code, "message": message}},
            hints=[],
        )

    def _run(self, session: Session, state: dict, tool: str, command: str,
             params: dict, classification: str) -> dict:
        result = session.client.request("command", params)
        if classification != policy.READ:
            self._audit.record(session.id, tool, {"command": command}, "allowed")
        capped = output.cap(result.get("output", ""), self._max_bytes)
        payload = {
            "ok": result.get("ok"),
            "error": result.get("error"),
            "output": capped["text"],
            "bytes": capped["bytes"],
            "total_bytes": capped["total_bytes"],
        }
        return output.envelope(state=state, payload=payload, hints=[],
                               truncated=capped["truncated"])

    # -- tools -------------------------------------------------------------

    def session_open(self, program: str | None = None, args: list[str] | None = None) -> dict:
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
        sess = self._session(session)
        self._mgr.close(sess.id)
        return output.envelope(state={}, payload={"closed": sess.id}, hints=[])

    def session_state(self, session: str | None = None) -> dict:
        sess = self._session(session)
        state = self._state(sess)
        return output.envelope(state=state, payload=state, hints=[])

    def search_commands(self, query: str, limit: int = 10, session: str | None = None) -> dict:
        sess = self._session(session)
        state = self._state(sess)
        results = self._catalog(sess).search(query, state=state, limit=limit)
        payload = {"query": query, "results": [asdict(entry) for entry in results]}
        return output.envelope(state=state, payload=payload, hints=[])

    def command_detail(self, name: str, session: str | None = None) -> dict:
        sess = self._session(session)
        state = self._state(sess)
        entry = self._catalog(sess).get(name)
        if entry is None:
            return output.envelope(
                state=state,
                payload={"error": "unknown command", "name": name},
                hints=[],
            )
        return output.envelope(state=state, payload=asdict(entry), hints=[])

    def gef_run(self, command: str, allow_mutation: bool = False,
                timeout: float | None = None, session: str | None = None) -> dict:
        sess = self._session(session)
        state = self._state(sess)
        entry = self._catalog(sess).get(command)
        classification = policy.classify_gef_command(
            name=command,
            syntax=entry.syntax if entry else "",
            doc=entry.doc if entry else "",
        )
        try:
            policy.check(classification, granted=sess.capabilities,
                         allow_mutation=allow_mutation)
        except policy.PolicyError as exc:
            return self._deny(sess, state, "gef_run", {"command": command},
                              exc.code, exc.message)

        params: dict[str, Any] = {"command": command}
        if timeout:
            params["timeout"] = timeout
        return self._run(sess, state, "gef_run", command, params, classification)

    def gdb_run(self, command: str, allow_mutation: bool = False,
                session: str | None = None) -> dict:
        sess = self._session(session)
        state = self._state(sess)
        classification = policy.classify_gdb_command(command)
        if classification is None:
            return self._deny(
                sess, state, "gdb_run", {"command": command}, "denied",
                "unrecognised GDB command; search the GEF catalog instead",
            )
        try:
            policy.check(classification, granted=sess.capabilities,
                         allow_mutation=allow_mutation)
        except policy.PolicyError as exc:
            return self._deny(sess, state, "gdb_run", {"command": command},
                              exc.code, exc.message)
        return self._run(sess, state, "gdb_run", command, {"command": command}, classification)
