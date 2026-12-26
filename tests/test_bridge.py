import queue
import socket
import threading
import time

import pytest

from gef_mcp.agent.bridge import Bridge, BridgeError
from gef_mcp.protocol import FrameReader, encode_frame, auth_frame, request_frame


class MainThread:
    """Stands in for gdb.post_event: a queue a 'main thread' drains."""

    def __init__(self):
        self.q = queue.Queue()

    def __call__(self, fn):
        self.q.put(fn)

    def drain(self, timeout=2.0):
        fn = self.q.get(timeout=timeout)
        fn()


def start_bridge(handler, **kw):
    main = MainThread()
    path = f"/tmp/gef-mcp-test-{time.monotonic_ns()}.sock"
    bridge = Bridge(path, "secret", executor=main, handler=handler, **kw)
    bridge.start()
    return bridge, main, path


def call(path, token, method, params, read_timeout=5.0):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(read_timeout)
    s.connect(path)
    s.sendall(encode_frame(auth_frame(token)))
    s.sendall(encode_frame(request_frame("r1", method, params)))
    reader = FrameReader()
    frames = []
    while not frames:
        frames = reader.feed(s.recv(65536))
    s.close()
    return frames[0]


def test_timeout_does_not_signal_a_command_that_already_finished():
    """A timer that fires after the answer must not interrupt the human's session."""
    cancelled = threading.Event()

    def handler(method, params):
        return {"output": "done"}

    bridge, main, path = start_bridge(handler, on_cancel=cancelled.set)
    result = {}
    t = threading.Thread(target=lambda: result.update(
        call(path, "secret", "command", {"command": "vmmap", "timeout": 0.4})))
    t.start()
    main.drain()
    t.join(5)
    time.sleep(0.9)                       # let the timer fire after the answer
    bridge.stop()
    assert result["ok"] is True
    assert not cancelled.is_set()


def test_rejected_auth_is_logged(caplog):
    import logging

    bridge, main, path = start_bridge(lambda m, p: {"ok": True})
    with caplog.at_level(logging.WARNING, logger="gef_mcp.agent"):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(path)
        s.sendall(encode_frame(auth_frame("wrong")))
        s.recv(65536)
        s.close()
    bridge.stop()
    assert any("auth" in record.getMessage().lower() for record in caplog.records)


def test_hello_frame_is_sent_after_auth():
    bridge, main, path = start_bridge(lambda m, p: {"ok": True},
                                      hello={"gdb_version": "17.1"})
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(path)
    s.sendall(encode_frame(auth_frame("secret")))
    reader = FrameReader()
    frames = []
    while not frames:
        frames = reader.feed(s.recv(65536))
    s.close()
    bridge.stop()
    assert frames[0] == {"type": "hello", "protocol": 1,
                         "agent": {"gdb_version": "17.1"}}


def test_request_is_handled_on_the_main_thread():
    seen = {}

    def handler(method, params):
        seen["thread"] = threading.current_thread().name
        return {"echo": params["command"]}

    bridge, main, path = start_bridge(handler)
    result = {}
    t = threading.Thread(target=lambda: result.update(call(path, "secret", "command", {"command": "vmmap"})))
    t.start()
    main.drain()
    t.join(5)
    bridge.stop()
    assert result["ok"] is True and result["result"] == {"echo": "vmmap"}
    assert seen["thread"] != t.name          # handler ran on the draining thread, not the socket thread


def test_unauthenticated_connection_is_refused():
    bridge, main, path = start_bridge(lambda m, p: {"ok": True})
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(path)
    s.sendall(encode_frame(auth_frame("wrong")))
    data = s.recv(65536)
    s.close()
    bridge.stop()
    assert b"auth" in data.lower() or data == b""


def test_handler_error_becomes_an_error_frame():
    def handler(method, params):
        raise BridgeError("precondition", "needs a running target", {"requires_running": True})

    bridge, main, path = start_bridge(handler)
    result = {}
    t = threading.Thread(target=lambda: result.update(call(path, "secret", "command", {"command": "heap chunks"})))
    t.start()
    main.drain()
    t.join(5)
    bridge.stop()
    assert result["ok"] is False
    assert result["error"]["code"] == "precondition"
    assert result["error"]["detail"] == {"requires_running": True}


def test_command_timeout_cancels_and_reports():
    cancelled = threading.Event()
    gate = threading.Event()

    def handler(method, params):
        gate.wait(5)                      # simulates a command that never returns
        return {"output": "late"}

    bridge, main, path = start_bridge(handler, on_cancel=cancelled.set)
    result = {}
    t = threading.Thread(target=lambda: result.update(
        call(path, "secret", "command", {"command": "kwalk rbtree", "timeout": 0.3})))
    t.start()
    main.drain()                          # handler is now blocked on the main thread
    t.join(6)
    bridge.stop()
    gate.set()
    assert cancelled.is_set()
    assert result["ok"] is False and result["error"]["code"] == "timeout"


def test_cancel_request_is_answered_while_the_main_thread_is_blocked():
    cancelled = threading.Event()
    gate = threading.Event()

    def handler(method, params):
        gate.wait(5)
        return {"output": "late"}

    bridge, main, path = start_bridge(handler, on_cancel=cancelled.set)

    s1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s1.settimeout(5)
    s1.connect(path)
    s1.sendall(encode_frame(auth_frame("secret")))
    s1.sendall(encode_frame(request_frame("r1", "command", {"command": "continue"})))
    drainer = threading.Thread(target=main.drain)
    drainer.start()
    time.sleep(0.2)                        # main thread is now stuck inside the handler

    s2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s2.settimeout(5)
    s2.connect(path)
    s2.sendall(encode_frame(auth_frame("secret")))
    s2.sendall(encode_frame(request_frame("r2", "cancel", {})))
    reader = FrameReader()
    frames = []
    while not frames:
        frames = reader.feed(s2.recv(65536))

    assert frames[0]["result"] == {"cancelled": True}
    assert cancelled.is_set()

    gate.set()
    drainer.join(5)
    bridge.stop()
    s1.close()
    s2.close()
