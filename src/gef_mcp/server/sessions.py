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


def _tail(path: Path, lines: int = 20) -> str:
    """Last lines of a log file, so a failed start is diagnosable."""
    try:
        content = path.read_text(errors="replace").splitlines()
    except OSError:
        return "(no gdb output captured)"
    return "\n".join(content[-lines:]) or "(no gdb output captured)"


class SessionError(Exception):
    """A session could not be created."""

    def __init__(self, message: str, session_id: str | None = None) -> None:
        super().__init__(message)
        self.session_id = session_id


@dataclass
class Session:
    id: str
    kind: str                      # "owned" | "remote"
    client: AgentClient
    capabilities: frozenset
    hello: dict
    process: subprocess.Popen | None = None
    instance: Any = None


class SessionManager:
    def __init__(
        self,
        *,
        home: Path | None = None,
        capabilities: Iterable[str] = frozenset({"read"}),
        agent_path: Path | None = None,
        startup_timeout: float = 90.0,
    ) -> None:
        self._home = Path(home) if home is not None else None
        self._capabilities = frozenset(capabilities)
        self._agent_path = Path(agent_path) if agent_path is not None else None
        self._startup_timeout = startup_timeout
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

        socket_path = provision.session_socket_path(instance, session_id)
        token_path = provision.session_token_path(instance, session_id)
        log_path = token_path.parent / "gdb.log"

        # stdin stays open: GDB must sit at its prompt for post_event to run.
        # stderr goes to a file so a failed start is diagnosable.
        log_file = open(log_path, "w")
        try:
            process = subprocess.Popen(
                command,
                env={**os.environ, **env},
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=log_file,
                start_new_session=True,
            )
        except OSError as exc:
            log_file.close()
            provision.remove_session_files(instance, session_id)
            raise SessionError(f"could not start gdb: {exc}", session_id=session_id) from exc

        try:
            self._await_files(process, [socket_path, token_path],
                              timeout=self._startup_timeout)
            token = token_path.read_text().strip()
            if not token:
                raise SessionError("the agent wrote an empty token file",
                                   session_id=session_id)
            client = AgentClient(str(socket_path), token)
            hello = client.connect()
        except Exception as exc:
            log_file.close()
            self._terminate(process)
            provision.remove_session_files(instance, session_id)
            tail = _tail(log_path)
            raise SessionError(f"{exc}\ngdb output:\n{tail}", session_id=session_id) from exc

        log_file.close()
        return self._register(Session(
            id=session_id,
            kind="owned",
            client=client,
            capabilities=self._capabilities,
            hello=hello,
            process=process,
            instance=instance,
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
            self._terminate(session.process)
        if session.instance is not None:
            provision.remove_session_files(session.instance, session.id)
        if self._current == session_id:
            self._current = next(iter(self._sessions), None)

    @staticmethod
    def _terminate(process: subprocess.Popen) -> None:
        try:
            if process.stdin is not None:
                process.stdin.close()
        except Exception:
            pass
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()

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
