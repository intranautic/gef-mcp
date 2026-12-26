from gef_mcp.server.output import cap, envelope, paginate, strip_ansi


def test_cap_marks_truncation_and_strips_ansi():
  text = "\x1b[31m" + ("a" * 500) + "\x1b[0m"
  out = cap(text, max_bytes=100)
  assert out["truncated"] is True
  assert out["bytes"] == 100 and out["total_bytes"] == 500
  assert out["text"] == "a" * 100
  assert "\x1b" not in out["text"]


def test_cap_leaves_small_output_untouched():
  out = cap("hello", max_bytes=100)
  assert out == {"text": "hello", "truncated": False, "bytes": 5, "total_bytes": 5}


def test_paginate_reports_window_and_more():
  page = paginate(list(range(10)), offset=5, limit=3)
  assert page == {
    "items": [5, 6, 7],
    "offset": 5,
    "limit": 3,
    "total": 10,
    "has_more": True,
  }
  assert paginate(list(range(2)), offset=0, limit=5)["has_more"] is False


def test_envelope_shape():
  env = envelope(
    state={"mode": "userspace"}, payload={"output": "x"}, hints=["try xinfo"]
  )
  assert env == {
    "session": {"mode": "userspace"},
    "data": {"output": "x"},
    "hints": ["try xinfo"],
    "truncated": False,
  }


def test_strip_ansi_is_shared_with_agent_semantics():
  assert strip_ansi("\x1b[1mbold\x1b[0m") == "bold"
