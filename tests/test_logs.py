"""logs.build_archive: the schema-1 support ZIP with tokens excluded."""

import hashlib
import json
import zipfile
from pathlib import Path

from gef_mcp.server.logs import build_archive, preview_archive

TOKEN = "bridge-token-s3cr3t-value"


def make_home(tmp_path: Path) -> Path:
  home = tmp_path / "home"
  sessions = home / "sessions"
  sessions.mkdir(parents=True)

  good = sessions / "srv-good.jsonl"
  good.write_text(
    json.dumps({"event": "call_started", "call_id": "c1", "arguments": "heap chunks"})
    + "\n"
    + json.dumps({"event": "call_finished", "call_id": "c1", "outcome": "ok"})
    + "\n"
  )
  lifecycle = sessions / "srv-idle.jsonl"
  lifecycle.write_text(json.dumps({"event": "agent_session"}) + "\n")

  gef = home / "gef"
  gef.mkdir()
  (gef / "gef.lock").write_text("pid=4321\n")

  logdir = home / "tmp" / "sess-one"
  logdir.mkdir(parents=True)
  (logdir / "gdb.log").write_text("gdb stderr line\n")

  tokendir = home / "tmp" / "sess-two"
  tokendir.mkdir(parents=True)
  (tokendir / "agent.token").write_text(TOKEN)
  return home


def read_toc(archive: Path) -> dict:
  with zipfile.ZipFile(archive) as zf:
    return json.loads(zf.read("gef-mcp-logs.json"))


def test_archive_defaults_to_sanitized_diagnostics_only(tmp_path):
  home = make_home(tmp_path)
  out = tmp_path / "support.zip"
  result = build_archive(out, home=home)
  assert result["archive"] == str(out)
  assert out.is_file()
  assert set(result["files"]) == {"gef-mcp-logs.json", "diagnostics.txt"}
  assert any("srv-good" in entry for entry in result["skipped"])
  assert any("gef.lock" in entry for entry in result["skipped"])
  assert any("gdb.log" in entry for entry in result["skipped"])


def test_explicit_trace_export_is_sanitized_and_checksums_match(tmp_path):
  home = make_home(tmp_path)
  trace = home / "sessions" / "srv-current.jsonl"
  trace.write_text(
    '{"v":1,"event":"call_started","tool":"gef_run","arguments":"heap chunks","call_id":"opaque"}\n'
    '{"v":1,"event":"call_finished","outcome":"ok","duration_ms":50,"call_id":"opaque"}\n'
  )
  out = tmp_path / "support.zip"
  result = build_archive(out, home=home, include_traces=True)
  toc = read_toc(out)
  assert toc["schema"] == 1
  assert toc["created"]
  assert {entry["name"] for entry in toc["files"]} == set(result["files"]) - {
    "gef-mcp-logs.json"
  }
  with zipfile.ZipFile(out) as zf:
    for entry in toc["files"]:
      data = zf.read(entry["name"])
      assert len(data) == entry["bytes"]
      assert hashlib.sha256(data).hexdigest() == entry["sha256"]
      assert "source" not in entry
  with zipfile.ZipFile(out) as zf:
    trace_summary = zf.read("sessions/srv-current.json")
    assert b"call_started" in trace_summary
    assert b"heap chunks" not in trace_summary
    assert b"call_id" not in trace_summary


def test_token_files_and_token_content_never_enter_the_archive(tmp_path):
  home = make_home(tmp_path)
  leaky = home / "sessions" / "srv-leaky.jsonl"
  leaky.write_text(
    json.dumps(
      {
        "v": 1,
        "event": "call_started",
        "tool": "gef_run",
          "arguments": TOKEN,
          "call_id": "opaque",
      }
    )
    + "\n"
  )
  out = tmp_path / "support.zip"
  result = build_archive(out, home=home, include_traces=True)
  assert any("srv-leaky" in item for item in result["skipped"])
  assert not any(name.endswith(".token") for name in result["files"])
  with zipfile.ZipFile(out) as zf:
    for name in zf.namelist():
      assert TOKEN.encode("utf-8") not in zf.read(name)


def test_atomic_write_leaves_no_temporary_files(tmp_path):
  home = make_home(tmp_path)
  out = tmp_path / "support.zip"
  build_archive(out, home=home)
  assert sorted(p.name for p in tmp_path.iterdir()) == ["home", "support.zip"]


def test_empty_home_still_produces_diagnostics(tmp_path):
  home = tmp_path / "nothing-here"
  out = tmp_path / "support.zip"
  result = build_archive(out, home=home)
  assert result["files"] == ["gef-mcp-logs.json", "diagnostics.txt"]
  toc = read_toc(out)
  assert toc["schema"] == 1
  assert [entry["name"] for entry in toc["files"]] == ["diagnostics.txt"]


def test_preview_matches_archive_selection_without_writing(tmp_path):
  home = make_home(tmp_path)
  preview = preview_archive(home=home, include_traces=True)
  assert not (tmp_path / "preview.zip").exists()
  out = tmp_path / "preview.zip"
  result = build_archive(out, home=home, include_traces=True)
  assert preview["files"] == result["files"][1:]
  assert preview["total_bytes"] > 0


def test_preview_excludes_active_trace_files(tmp_path, monkeypatch):
  from gef_mcp.server.trace import Trace

  home = tmp_path / "home"
  trace = Trace(home=home, enabled=True)
  trace.call_started("call", "gef_run", "private")

  preview = preview_archive(home=home, include_traces=True)

  assert not any(name.startswith("sessions/") for name in preview["files"])
  assert any("active" in item for item in preview["skipped"])
  trace.close()


def test_archive_refuses_too_small_size_limit_and_preserves_existing(tmp_path):
  home = make_home(tmp_path)
  out = tmp_path / "existing.zip"
  out.write_bytes(b"previous archive")

  try:
    build_archive(out, home=home, max_bytes=1)
  except ValueError as exc:
    assert "size limit" in str(exc)
  else:
    raise AssertionError("oversized archive should be rejected")

  assert out.read_bytes() == b"previous archive"


def test_preview_reports_size_limit_without_writing(tmp_path):
  home = make_home(tmp_path)

  preview = preview_archive(home=home, max_bytes=1)

  assert preview["files"] != []
  assert any("size limit" in reason for reason in preview["skipped"])
  assert preview["total_bytes"] > preview["max_bytes"]


def test_sanitized_export_excludes_source_paths_and_raw_diagnostics(tmp_path):
  home = make_home(tmp_path)
  secret_trace = home / "sessions" / "srv-private.jsonl"
  secret_trace.write_text(
    json.dumps(
      {
        "v": 1,
        "event": "call_started",
        "tool": "gef_run",
        "arguments": "SYNTHETIC_PATH_SECRET",
        "call_id": "opaque",
      }
    )
    + "\n"
  )
  out = tmp_path / "safe.zip"
  build_archive(out, home=home, include_traces=True)
  with zipfile.ZipFile(out) as archive:
    content = b"\n".join(archive.read(name) for name in archive.namelist())
  assert b"SYNTHETIC_PATH_SECRET" not in content
  assert b'"source"' not in content


def test_invalid_archive_member_name_is_rejected(tmp_path, monkeypatch):
  from gef_mcp.server import logs

  home = tmp_path / "home"
  home.mkdir()
  monkeypatch.setattr(
    logs,
    "_collect",
    lambda *_args, **_kwargs: ([("../escape", b"nope")], []),
  )

  try:
    build_archive(tmp_path / "unsafe.zip", home=home)
  except ValueError as exc:
    assert "unsafe archive member" in str(exc)
  else:
    raise AssertionError("unsafe archive member should be rejected")
