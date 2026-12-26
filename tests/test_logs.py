"""logs.build_archive: the schema-1 support ZIP with tokens excluded."""

import hashlib
import json
import zipfile
from pathlib import Path

from gef_mcp.server.logs import build_archive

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


def test_archive_collects_traces_diagnostics_lock_and_gdb_log(tmp_path):
  home = make_home(tmp_path)
  out = tmp_path / "support.zip"
  result = build_archive(out, home=home)
  assert result["archive"] == str(out)
  assert out.is_file()
  assert set(result["files"]) == {
    "gef-mcp-logs.json",
    "sessions/srv-good.jsonl",
    "diagnostics.txt",
    "gef.lock",
    "logs/sess-one-gdb.log",
  }
  assert len(result["skipped"]) == 1
  assert "srv-idle" in result["skipped"][0]
  assert "call_started" in result["skipped"][0]


def test_toc_schema_and_checksums_match_member_bytes(tmp_path):
  home = make_home(tmp_path)
  out = tmp_path / "support.zip"
  result = build_archive(out, home=home)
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
      assert entry["source"] == "doctor" or Path(entry["source"]).is_file()
  with zipfile.ZipFile(out) as zf:
    assert b"gdb stderr line\n" == zf.read("logs/sess-one-gdb.log")
    assert b"pid=4321\n" == zf.read("gef.lock")
    assert b"call_started" in zf.read("sessions/srv-good.jsonl")
    assert b"PASS" in zf.read("diagnostics.txt") or b"WARN" in zf.read(
      "diagnostics.txt"
    )


def test_token_files_and_token_content_never_enter_the_archive(tmp_path):
  home = make_home(tmp_path)
  leaky = home / "sessions" / "srv-leaky.jsonl"
  leaky.write_text(json.dumps({"event": "call_started", "arguments": TOKEN}) + "\n")
  out = tmp_path / "support.zip"
  result = build_archive(out, home=home)
  assert any("srv-leaky" in entry for entry in result["skipped"])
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
