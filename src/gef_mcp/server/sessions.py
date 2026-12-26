"""Session lifecycle: owned GDB processes and remote attachments.

Standard library only. An owned session runs against the managed GEF instance;
a remote session attaches to an agent a human started in their own GDB and
changes nothing about it.
"""

from __future__ import annotations

import os
import subprocess
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from gef_mcp.server import provision
from gef_mcp.server.client import AgentClient


class SessionError(Exception):
    """A session could not be created."""


@dataclass
class Session:
    id: str
    kind: str                      # "owned" | "remote"
    client: AgentClient
    capabilities: frozenset
    hello: dict
    process: subprocess.Popen | None = None


class SessionManager:
    def __init__(
        self,
        *,
        home: Path | None = None,
        capabilities: Iterable[str] = frozenset({"read"}),
        agent_path: Path | None = None,
    ) -> None:
        self._home = Path(home) if home is not None else None
        self._capabilities = frozenset(capabilities)
        self._agent_path = Path(agent_path) if agent_path is not None else None
        self._sessions: dict[str, Session] = {}
        self._current: str | None = None

    # -- creation ----------------------------------------------------------

    def create_owned(self, program: str | None = None, args: list[str] | None = None) -> Session:
        if self._agent_path is None:
            raise SessionError("an agent path is required to create an owned session")

        instance = provision.ensure_instance(self._home)
        session_id = uuid.uuid4().hex[:12]
        env = provision.session_env(instance, session_id)
        init = provision.write_session_init(instance, session_id, self._agent_path)

        command = ["gdb", "-q", "-nx", "-x", str(init)]
        if program:
            command.append(str(program))
        if args:
            command.extend(str(a) for a in args)

        # stdin stays open: GDB must sit at its prompt for post_event to run.
        process = subprocess.Popen(
            command,
            env={**os.environ, **env},
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )

        socket_path = provision.session_socket_path(instance, session_id)
        token_path = provision.session_token_path(instance, session_id)
        self._await_files(process, [socket_path, token_path], timeout=90.0)
        token = token_path.read_text().strip()

        client = AgentClient(str(socket_path), token)
        hello = client.connect()
        return self._register(Session(
            id=session_id,
            kind="owned",
            client=client,
            capabilities=self._capabilities,
            hello=hello,
            process=process,
        ))

    def attach_remote(self, socket_path: str, token: str,
                      *, capabilities: Iterable[str] | None = None) -> Session:
        """Attach to a human's agent.

        A remote session defaults to read-only: the server's capabilities were
        granted for sessions it owns, and a human's live debugger has not
        consented to anything more. An explicit grant must be passed by the
        caller; the MCP tool surface never does.
        """
        client = AgentClient(str(socket_path), token)
        hello = client.connect()
        return self._register(Session(
            id=uuid.uuid4().hex[:12],
            kind="remote",
            client=client,
            capabilities=frozenset(capabilities) if capabilities is not None
            else frozenset({"read"}),
            hello=hello,
        ))

    # -- lookup and lifecycle ---------------------------------------------

    def get(self, session_id: str | None = None) -> Session:
        if session_id is None:
            if self._current is None:
                raise KeyError("no current session")
            session_id = self._current
        return self._sessions[session_id]

    def set_current(self, session_id: str) -> None:
        if session_id not in self._sessions:
            raise KeyError(session_id)
        self._current = session_id

    def sessions(self) -> list[Session]:
        return list(self._sessions.values())

    def close(self, session_id: str) -> None:
        session = self._sessions.pop(session_id, None)
        if session is None:
            return
        session.client.close()
        if session.process is not None:
            try:
                session.process.stdin.close()
            except Exception:
                pass
            session.process.terminate()
            try:
                session.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                session.process.kill()
        if self._current == session_id:
            self._current = next(iter(self._sessions), None)

    def close_all(self) -> None:
        for session_id in list(self._sessions):
            self.close(session_id)

    # -- internals ---------------------------------------------------------

    def _register(self, session: Session) -> Session:
        self._sessions[session.id] = session
        self._current = session.id
        return session

    @staticmethod
    def _await_files(process: subprocess.Popen, paths: list[Path], *, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if all(path.exists() for path in paths):
                return
            if process.poll() is not None:
                raise SessionError(
                    f"gdb exited with status {process.returncode} before the agent started"
                )
            time.sleep(0.05)
        missing = ", ".join(str(p) for p in paths if not p.exists())
        raise SessionError(f"agent did not start within {timeout:.0f}s; missing: {missing}")
