"""Length-prefixed JSON framing shared by the in-GDB agent and the MCP server.

A frame is a 4-byte big-endian unsigned length followed by a UTF-8 JSON object.
This module is standard-library only: it is imported inside GDB's interpreter.
"""

from __future__ import annotations

import json
import struct
from typing import Any

PROTOCOL_VERSION = 1

_HEADER = struct.Struct(">I")
DEFAULT_MAX_FRAME_BYTES = 8 * 1024 * 1024


def encode_frame(obj: dict) -> bytes:
    """Serialise one message to a length-prefixed frame."""
    payload = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return _HEADER.pack(len(payload)) + payload


class FrameReader:
    """Incremental frame decoder; feed it socket bytes, get back messages."""

    def __init__(self, max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES) -> None:
        self._max = max_frame_bytes
        self._buf = bytearray()
        self._expected: int | None = None

    def feed(self, data: bytes) -> list[dict]:
        """Append bytes and return every frame that is now complete."""
        self._buf += data
        frames: list[dict] = []
        while True:
            if self._expected is None:
                if len(self._buf) < _HEADER.size:
                    return frames
                (self._expected,) = _HEADER.unpack_from(self._buf, 0)
                del self._buf[: _HEADER.size]
                if self._expected > self._max:
                    raise ValueError(
                        f"frame too large: {self._expected} bytes > {self._max}"
                    )
            if len(self._buf) < self._expected:
                return frames
            payload = bytes(self._buf[: self._expected])
            del self._buf[: self._expected]
            self._expected = None
            frames.append(json.loads(payload.decode("utf-8")))


def hello_frame(agent_info: dict) -> dict:
    return {"type": "hello", "protocol": PROTOCOL_VERSION, "agent": agent_info}


def auth_frame(token: str) -> dict:
    return {"type": "auth", "token": token}


def request_frame(id: str, method: str, params: dict) -> dict:
    return {"type": "request", "id": id, "method": method, "params": params}


def response_frame(id: str, result: dict) -> dict:
    return {"type": "response", "id": id, "ok": True, "result": result, "error": None}


def error_frame(id: str, code: str, message: str, detail: dict | None = None) -> dict:
    return {
        "type": "response",
        "id": id,
        "ok": False,
        "result": None,
        "error": {"code": code, "message": message, "detail": detail},
    }


def event_frame(kind: str, data: dict) -> dict:
    return {"type": "event", "kind": kind, "data": data}
