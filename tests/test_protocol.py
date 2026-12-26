from gef_mcp.protocol import (FrameReader, encode_frame, hello_frame, request_frame,
                              response_frame, error_frame, event_frame, auth_frame,
                              PROTOCOL_VERSION)


def test_roundtrip_single_frame():
    frame = encode_frame(request_frame("r1", "command", {"command": "heap chunks"}))
    assert FrameReader().feed(frame) == [{"type": "request", "id": "r1",
                                          "method": "command",
                                          "params": {"command": "heap chunks"}}]


def test_partial_and_multiple_frames():
    a = encode_frame(event_frame("stop", {"reason": "SIGINT"}))
    b = encode_frame(response_frame("r2", {"output": "ok"}))
    reader = FrameReader()
    assert reader.feed(a[:5]) == []
    assert reader.feed(a[5:] + b) == [{"type": "event", "kind": "stop",
                                       "data": {"reason": "SIGINT"}},
                                      {"type": "response", "id": "r2", "ok": True,
                                       "result": {"output": "ok"}, "error": None}]


def test_hello_and_auth_carry_protocol_version():
    assert hello_frame({"gef_commit": "abc"})["protocol"] == PROTOCOL_VERSION
    assert auth_frame("t0ken") == {"type": "auth", "token": "t0ken"}


def test_error_frame_shape():
    assert error_frame("r3", "precondition", "needs running target",
                       {"requires_running": True}) == {
        "type": "response", "id": "r3", "ok": False, "result": None,
        "error": {"code": "precondition", "message": "needs running target",
                  "detail": {"requires_running": True}}}


def test_oversized_length_is_rejected():
    reader = FrameReader(max_frame_bytes=64)
    try:
        reader.feed((1 << 20).to_bytes(4, "big"))
    except ValueError as exc:
        assert "frame too large" in str(exc)
    else:
        raise AssertionError("expected ValueError")
