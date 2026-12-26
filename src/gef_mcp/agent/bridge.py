"""Socket bridge that marshals requests onto GDB's main thread.

Standard library only: this module is imported inside GDB's interpreter, where
no third-party package is available.

Threading contract: the socket threads never call GDB. Every request is handed
to ``executor`` (``gdb.post_event`` in production) and the handler runs there.
The one exception is ``cancel`` and command timeouts, which must be answered
while the main thread is blocked inside a command.
"""

from __future__ import annotations

import logging
import os
import socket
import threading
from typing import Any, Callable

from gef_mcp.protocol import (
    FrameReader,
    encode_frame,
    error_frame,
    hello_frame,
    response_frame,
)

log = logging.getLogger("gef_mcp.agent")


class BridgeError(Exception):
    """Raised by a handler to answer with a structured error frame."""

    def __init__(self, code: str, message: str, detail: dict | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.detail = detail


class Bridge:
    """Authenticated UNIX-socket server dispatching work to one main thread."""

    def __init__(
        self,
        socket_path: str,
        token: str,
        *,
        executor: Callable[[Callable[[], None]], None],
        handler: Callable[[str, dict], dict],
        on_cancel: Callable[[], None] | None = None,
        hello: dict | None = None,
    ) -> None:
        self._path = socket_path
        self._token = token
        self._executor = executor
        self._handler = handler
        self._on_cancel = on_cancel
        self._hello = hello
        self._listener: socket.socket | None = None
        self._threads: list[threading.Thread] = []
        self._stopped = threading.Event()

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> None:
        if os.path.exists(self._path):
            os.unlink(self._path)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(self._path)
        os.chmod(self._path, 0o600)
        listener.listen(8)
        self._listener = listener
        accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        accept_thread.start()
        self._threads.append(accept_thread)

    def stop(self) -> None:
        self._stopped.set()
        if self._listener is not None:
            try:
                self._listener.close()
            except OSError:
                pass
        for thread in list(self._threads):
            thread.join(timeout=1.0)
        try:
            os.unlink(self._path)
        except OSError:
            pass

    # -- connection handling ----------------------------------------------

    def _accept_loop(self) -> None:
        while not self._stopped.is_set():
            try:
                conn, _ = self._listener.accept()
            except OSError:
                return
            thread = threading.Thread(target=self._serve_connection, args=(conn,), daemon=True)
            thread.start()
            self._threads.append(thread)

    def _serve_connection(self, conn: socket.socket) -> None:
        reader = FrameReader()
        write_lock = threading.Lock()
        authed = False
        try:
            while not self._stopped.is_set():
                data = conn.recv(65536)
                if not data:
                    return
                for message in reader.feed(data):
                    if not authed:
                        if message.get("type") == "auth" and message.get("token") == self._token:
                            authed = True
                            log.info("client authenticated on %s", self._path)
                            # The hello is a static snapshot taken on the main
                            # thread before the bridge started: this thread must
                            # never call GDB.
                            if self._hello is not None:
                                self._send(conn, write_lock, hello_frame(self._hello))
                            continue
                        log.warning("auth rejected on %s", self._path)
                        self._send(conn, write_lock, error_frame(
                            str(message.get("id", "")), "auth", "invalid or missing token"))
                        return
                    if message.get("type") != "request":
                        continue
                    self._dispatch(conn, write_lock, message)
        except (OSError, ValueError):
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _send(self, conn: socket.socket, write_lock: threading.Lock, frame: dict) -> None:
        data = encode_frame(frame)
        with write_lock:
            try:
                conn.sendall(data)
            except OSError:
                pass

    # -- request handling --------------------------------------------------

    def _dispatch(self, conn: socket.socket, write_lock: threading.Lock, message: dict) -> None:
        request_id = str(message.get("id", ""))
        method = str(message.get("method", ""))
        params = message.get("params") or {}

        # cancel must not wait for the main thread: it exists precisely because
        # the main thread is busy.
        if method == "cancel":
            if self._on_cancel is not None:
                self._on_cancel()
            self._send(conn, write_lock, response_frame(request_id, {"cancelled": True}))
            return

        guard = threading.Lock()
        state = {"answered": False, "finished": False}

        def answer(frame: dict) -> None:
            with guard:
                if state["answered"]:
                    return
                state["answered"] = True
            self._send(conn, write_lock, frame)

        def on_main() -> None:
            try:
                result = self._handler(method, params)
                frame = response_frame(request_id, result)
            except BridgeError as exc:
                frame = error_frame(request_id, exc.code, exc.message, exc.detail)
            except (Exception, KeyboardInterrupt) as exc:
                # KeyboardInterrupt arrives from our own cancel signal; it must
                # not escape into GDB's event loop.
                frame = error_frame(request_id, "internal", f"{type(exc).__name__}: {exc}")
            finally:
                with guard:
                    state["finished"] = True
            answer(frame)

        self._executor(on_main)

        timeout = params.get("timeout")
        if timeout:
            def expire() -> None:
                # Claim the answer atomically, so a command that already
                # finished is never interrupted by a late timer.
                with guard:
                    if state["answered"] or state["finished"]:
                        return
                    state["answered"] = True
                if self._on_cancel is not None:
                    self._on_cancel()
                self._send(conn, write_lock, error_frame(
                    request_id, "timeout", f"command timed out after {timeout}s"))

            timer = threading.Timer(float(timeout), expire)
            timer.daemon = True
            timer.start()
