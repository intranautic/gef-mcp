"""A scriptable stand-in for the in-GDB agent, for client-side tests."""

import hashlib
import os
import socket
import tempfile
import threading
import time

from gef_mcp.protocol import (
    FrameReader,
    encode_frame,
    error_frame,
    event_frame,
    hello_frame,
    response_frame,
)


DEFAULT_RESPONSES = {
    "state": {"gdb_version": "17.1", "mode": "userspace", "arch": "x86_64",
              "running": True, "kernel": False},
    "introspect": {"entries": []},
    "ping": {"pong": True},
}


class FakeAgent:
    """Answers the agent protocol from a scripted table."""

    def __init__(self, socket_path=None, token="tok", responses=None, push_events=(),
                 entries=None, state=None, hang_methods=()):
        if socket_path is None:
            socket_path = os.path.join(tempfile.mkdtemp(prefix="fake-agent-"), "agent.sock")
        self.path = socket_path
        self.token = token
        self.responses = responses or {}
        self.push_events = list(push_events)
        self.entries = list(entries) if entries is not None else []
        self.state = dict(state) if state is not None else dict(DEFAULT_RESPONSES["state"])
        self.hang_methods = set(hang_methods)
        self.introspect_calls = 0
        self.cancel_calls = 0
        self.requests = []
        self._listener = None
        self._thread = None
        self._stop = threading.Event()

    def _payload_for(self, method):
        if method in self.responses:
            return self.responses[method]
        if method == "cancel":
            self.cancel_calls += 1
            return {"cancelled": True}
        if method == "introspect":
            self.introspect_calls += 1
            return {"entries": self.entries}
        if method == "catalog_version":
            names = sorted(str(entry.get("name", "")) for entry in self.entries)
            digest = hashlib.sha256("\n".join(names).encode("utf-8")).hexdigest()
            return {"count": len(names), "digest": digest}
        if method == "state":
            return self.state
        return DEFAULT_RESPONSES.get(method, {"ok": True, "output": "fake output"})

    def start(self):
        self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._listener.bind(self.path)
        self._listener.listen(4)
        self._listener.settimeout(0.2)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        try:
            self._listener.close()
        except OSError:
            pass
        if self._thread is not None:
            self._thread.join(timeout=2)

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        reader = FrameReader()
        authed = False
        try:
            while not self._stop.is_set():
                data = conn.recv(65536)
                if not data:
                    return
                for message in reader.feed(data):
                    if not authed:
                        if message.get("type") == "auth" and message.get("token") == self.token:
                            authed = True
                            conn.sendall(encode_frame(hello_frame({"gdb_version": "17.1"})))
                            continue
                        conn.sendall(encode_frame(error_frame(
                            str(message.get("id", "")), "auth", "invalid token")))
                        return
                    if message.get("type") != "request":
                        continue
                    method = message.get("method")
                    self.requests.append((method, message.get("params") or {}))
                    if method in self.hang_methods:
                        # the main thread is stuck, but the socket keeps serving
                        continue
                    for event in self.push_events:
                        conn.sendall(encode_frame(event_frame(event["kind"], event.get("data", {}))))
                    payload = self._payload_for(method)
                    request_id = str(message.get("id", ""))
                    if payload.get("error"):
                        err = payload["error"]
                        conn.sendall(encode_frame(error_frame(
                            request_id, err.get("code", "error"),
                            err.get("message", ""), err.get("detail"))))
                    else:
                        conn.sendall(encode_frame(response_frame(request_id, payload)))
        except (OSError, ValueError):
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass
