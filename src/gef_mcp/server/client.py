"""Client side of the agent protocol.

Standard library only, plus our own framing module.
"""

from __future__ import annotations

import socket
import threading
from collections import deque
from collections.abc import Callable

from gef_mcp.protocol import FrameReader, auth_frame, encode_frame, request_frame


class AgentError(Exception):
  """An error frame from the agent, or a broken connection."""

  def __init__(self, code: str, message: str, detail: dict | None = None) -> None:
    super().__init__(message)
    self.code = code
    self.message = message
    self.detail = detail


class AgentClient:
  """One authenticated connection to an agent.

  Responses and pushed events share the connection, so a pending request skips
  over event frames instead of mistaking them for its answer.
  """

  def __init__(self, socket_path: str, token: str, *, timeout: float = 30.0) -> None:
    self._path = socket_path
    self._token = token
    self._timeout = timeout
    self._sock: socket.socket | None = None
    self._reader = FrameReader()
    self._pending: deque = deque()
    self._counter = 0
    # Concurrent MCP tool calls share one client, hence one socket: without
    # this lock, overlapping request() calls interleave their sends and
    # split response frames across two readers, corrupting both exchanges.
    self._lock = threading.Lock()

  def connect(self) -> dict:
    """Authenticate and return the agent's hello frame."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(self._timeout)
    sock.connect(self._path)
    self._sock = sock
    self._send(auth_frame(self._token))
    frame = self._read_until(lambda m: m.get("type") in ("hello", "response"))
    if frame.get("type") == "response":
      self._raise_for(frame)
    return frame

  def request(
    self, method: str, params: dict | None = None, *, timeout: float | None = None
  ) -> dict:
    """Send one request and wait for its answer; never run concurrently.

    The whole exchange (send, read past event frames, match the response id)
    is serialized per client: a frame read by the wrong waiter is lost
    forever, so overlapping callers take turns on the socket.
    """
    with self._lock:
      if self._sock is None:
        raise AgentError("not_connected", "connect() before request()")
      self._counter += 1
      request_id = f"r{self._counter}"
      self._send(request_frame(request_id, method, params or {}))
      if timeout is not None:
        self._sock.settimeout(timeout)
      try:
        frame = self._read_until(
          lambda m: m.get("type") == "response" and m.get("id") == request_id
        )
      finally:
        if timeout is not None:
          self._sock.settimeout(self._timeout)
      self._raise_for(frame)
      return frame.get("result") or {}

  def close(self) -> None:
    if self._sock is not None:
      try:
        self._sock.close()
      except OSError:
        pass
      self._sock = None

  # -- internals ---------------------------------------------------------

  def _send(self, frame: dict) -> None:
    self._sock.sendall(encode_frame(frame))

  def _next_frame(self) -> dict:
    if self._pending:
      return self._pending.popleft()
    while True:
      data = self._sock.recv(65536)
      if not data:
        raise AgentError("closed", "agent closed the connection")
      frames = self._reader.feed(data)
      if frames:
        self._pending.extend(frames)
        return self._pending.popleft()

  def _read_until(self, predicate: Callable[[dict], bool]) -> dict:
    while True:
      frame = self._next_frame()
      if predicate(frame):
        return frame

  @staticmethod
  def _raise_for(frame: dict) -> None:
    if frame.get("ok", False):
      return
    error = frame.get("error") or {}
    raise AgentError(
      str(error.get("code", "error")),
      str(error.get("message", "")),
      error.get("detail"),
    )
