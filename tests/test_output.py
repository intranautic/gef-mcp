from gef_mcp.server.output import cap, collapse_progress, envelope, paginate, strip_ansi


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


def test_progress_frames_collapse_to_the_final_frame():
  text = "line1\r  0%| a\r 50%| b\r100%| c\nline2"
  assert collapse_progress(text) == "100%| c\nline2"


def test_progress_collapse_keeps_plain_lines_untouched():
  assert collapse_progress("plain\nlines") == "plain\nlines"
  assert collapse_progress("no carriage returns at all") == "no carriage returns at all"


def test_progress_collapse_handles_tqdm_spam_and_trailing_reset():
  tqdm = (
    "\r  0%|          | 0/1 [00:00<?, ?it/s]"
    "\r100%|██████████| 1/1 [00:00<00:00, 10.2it/s]\n"
  )
  assert collapse_progress(tqdm) == "100%|██████████| 1/1 [00:00<00:00, 10.2it/s]\n"
  # a line that ends on a bare reset keeps the frame it overwrote
  assert collapse_progress("working\r\nnext") == "working\nnext"


def test_cap_collapses_progress_frames():
  out = cap("kmod\r  0%| scanning\r100%| done\nmodule X", max_bytes=1000)
  assert out["text"] == "100%| done\nmodule X"
  assert out["truncated"] is False


def test_normalize_ws_strips_trailing_whitespace_and_collapses_blank_runs():
  from gef_mcp.server.output import normalize_ws

  assert normalize_ws("keep  the  inner  spaces \n \n \nnext") == (
    "keep  the  inner  spaces\n\nnext"
  )
  assert normalize_ws("plain\nlines\n") == "plain\nlines\n"
def test_cap_normalizes_whitespace_and_ansi():
  out = cap("a \x1b[1;33mb\x1b[0m \n\n\n\nc  \n", max_bytes=1000)
  assert out["text"] == "a b\n\nc\n"
