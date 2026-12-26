"""Trace: persistent JSONL session traces and hook-link consumption."""

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

from gef_mcp.server import app
from gef_mcp.server.sessions import SessionManager
from gef_mcp.server.tools.meta import Tools
from gef_mcp.server.trace import Trace, consume_hook_links
from tests.fake_agent import FakeAgent


def read_entries(path: Path) -> list[dict]:
  return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def fresh_ts(minutes_ago: float = 1.0) -> str:
  moment = datetime.now(UTC) - timedelta(minutes=minutes_ago)
  return moment.isoformat()


def make_traced_tools(trace, responses=None, hang_methods=()):
  agent = FakeAgent(
    responses=responses or {},
    hang_methods=hang_methods,
    state={
      "gdb_version": "17.1",
      "mode": "userspace",
      "arch": "x86_64",
      "running": True,
      "kernel": False,
    },
  )
  agent.start()
  mgr = SessionManager(agent_path=None, capabilities=frozenset({"read"}))
  mgr.attach_remote(agent.path, agent.token, capabilities=frozenset({"read"}))
  return Tools(mgr, default_timeout=0.5, timeout_grace=0.2, trace=trace), agent


def test_record_writes_one_schema_line(tmp_path):
  trace = Trace(home=tmp_path, server_id="abc123def456", agent="opencode", enabled=True)
  trace.record("call_started", tool="gef_run", extra=7)
  assert trace.path.parent == tmp_path / "sessions"
  (entry,) = read_entries(trace.path)
  assert entry["v"] == 1
  assert entry["event"] == "call_started"
  assert entry["server"] == trace.server_id
  assert entry["agent"] == "opencode"
  assert "pid" not in entry
  assert entry["tool"] == "gef_run"
  assert "extra" not in entry
  datetime.fromisoformat(entry["ts"])  # parses as a timestamp


def test_file_created_lazily_on_first_record(tmp_path):
  trace = Trace(home=tmp_path, server_id="lazy01", enabled=True)
  assert not (tmp_path / "sessions").exists()
  trace.record("call_started", tool="gef_run")
  assert trace.path.is_file()
  assert len(read_entries(trace.path)) == 1


def test_env_agent_is_respected_and_env_id_is_ignored(monkeypatch, tmp_path):
  monkeypatch.setenv("GEF_MCP_ID", "my-custom-id")
  monkeypatch.setenv("GEF_MCP_AGENT", "claude-code")
  trace = Trace(home=tmp_path, enabled=True)
  # GEF_MCP_ID is dead surface: server ids are always generated, never seeded.
  assert trace.server_id != "my-custom-id"
  trace.record("call_started", tool="gef_run")
  (entry,) = read_entries(trace.path)
  assert entry["server"] == trace.server_id
  assert entry["agent"] == "claude-code"


def test_no_env_gives_generated_id_and_none_agent(monkeypatch, tmp_path):
  monkeypatch.delenv("GEF_MCP_ID", raising=False)
  monkeypatch.delenv("GEF_MCP_AGENT", raising=False)
  trace = Trace(home=tmp_path, enabled=True)
  assert len(trace.server_id) == 12
  trace.record("call_started", tool="gef_run")
  (entry,) = read_entries(trace.path)
  assert entry["server"] == trace.server_id
  assert entry["agent"] is None


def test_trace_is_opt_in_by_default(monkeypatch, tmp_path):
  monkeypatch.delenv("GEF_MCP_TRACE", raising=False)

  trace = Trace(home=tmp_path)
  trace.record("call_started", call_id="sensitive-call-id", arguments="SYNTHETIC_SECRET")

  assert not (tmp_path / "sessions").exists()
  assert trace.dropped == 0


def test_enabled_trace_persists_only_safe_call_metadata(monkeypatch, tmp_path):
  monkeypatch.setenv("GEF_MCP_TRACE", "1")
  trace = Trace(home=tmp_path, server_id="safe-id", agent="opencode", enabled=True)

  trace.call_started("opaque-id", "gef_run", "SYNTHETIC_ARGUMENT_SECRET")
  trace.call_finished("opaque-id", "error", 7, "SYNTHETIC_ERROR_SECRET /home/user/private")

  entries = read_entries(trace.path)
  serialized = trace.path.read_text()
  assert [entry["event"] for entry in entries] == ["call_started", "call_finished"]
  assert "SYNTHETIC_ARGUMENT_SECRET" not in serialized
  assert "SYNTHETIC_ERROR_SECRET" not in serialized
  assert "/home/user/private" not in serialized
  assert entries[0]["call_id"] == entries[1]["call_id"]
  assert entries[0]["call_id"] != "opaque-id"


def test_hook_link_is_not_written_when_history_disabled(monkeypatch, tmp_path):
  from gef_mcp.server.hooks import record

  monkeypatch.delenv("GEF_MCP_TRACE", raising=False)

  try:
    record(agent="claude", session_path="/private/transcript.jsonl", home=tmp_path)
  except RuntimeError as exc:
    assert "disabled" in str(exc)
  else:
    raise AssertionError("hook link should not be persisted when history is disabled")
  assert not (tmp_path / "hooks").exists()


def test_retention_removes_old_recognized_traces_but_preserves_legacy(tmp_path):
  from gef_mcp.server.trace import prune_history

  sessions = tmp_path / "sessions"
  sessions.mkdir()
  old = sessions / "old.jsonl"
  old.write_text(
    '{"v":1,"event":"call_started","tool":"gef_run","call_id":"opaque"}\n'
    '{"v":1,"event":"call_finished","outcome":"ok","call_id":"opaque","duration_ms":0}\n'
  )
  legacy = sessions / "legacy.jsonl"
  legacy.write_text('{"event":"old-format","arguments":"keep me"}\n')
  now = datetime.now(UTC)
  old_time = (now - timedelta(days=8)).timestamp()
  os.utime(old, (old_time, old_time))
  os.utime(legacy, (old_time, old_time))

  removed, error = prune_history(tmp_path, now=now)

  assert (removed, error) == (1, None)
  assert not old.exists()
  assert legacy.read_text() == '{"event":"old-format","arguments":"keep me"}\n'


def test_retention_prunes_closed_files_to_size_budget(tmp_path):
  from gef_mcp.server.trace import RETENTION_BYTES, prune_history

  sessions = tmp_path / "sessions"
  sessions.mkdir()
  files = [sessions / "one.jsonl", sessions / "two.jsonl"]
  for path in files:
    path.write_text(
      '{"v":1,"event":"call_started","tool":"gef_run","call_id":"opaque"}\n'
      '{"v":1,"event":"call_finished","outcome":"ok","call_id":"opaque","duration_ms":0}\n'
      + ("x" * (RETENTION_BYTES // 2 + 10))
    )
  now = datetime.now(UTC)
  older = (now - timedelta(hours=2)).timestamp()
  newer = (now - timedelta(hours=1)).timestamp()
  os.utime(files[0], (older, older))
  os.utime(files[1], (newer, newer))

  removed, error = prune_history(tmp_path, now=now)

  assert (removed, error) == (1, None)
  assert not files[0].exists()
  assert files[1].exists()


def test_retention_never_prunes_symlinked_trace(tmp_path):
  from gef_mcp.server.trace import prune_history

  sessions = tmp_path / "sessions"
  sessions.mkdir()
  target = tmp_path / "target.jsonl"
  target.write_text(
    '{"v":1,"event":"call_started","tool":"gef_run","call_id":"opaque"}\n'
    '{"v":1,"event":"call_finished","outcome":"ok","call_id":"opaque","duration_ms":0}\n'
  )
  link = sessions / "linked.jsonl"
  link.symlink_to(target)
  old = (datetime.now(UTC) - timedelta(days=8)).timestamp()
  os.utime(target, (old, old))

  removed, error = prune_history(tmp_path)

  assert (removed, error) == (0, None)
  assert link.is_symlink()
  assert target.exists()


def test_arguments_are_not_persisted(tmp_path):
  trace = Trace(home=tmp_path, enabled=True)
  trace.call_started("cid", "gef_run", "x" * 500)
  (entry,) = read_entries(trace.path)
  assert entry["event"] == "call_started"
  assert entry["tool"] == "gef_run"
  assert "arguments" not in entry


def test_started_and_finished_records_pair_opaque_ids_and_exclude_errors(tmp_path):
  trace = Trace(home=tmp_path, enabled=True)
  trace.call_started("cid1", "gef_run", "heap chunks")
  trace.call_finished("cid1", "ok", 42)
  trace.call_finished("cid2", "command-error", 5, error="boom")
  started, ok, failed = read_entries(trace.path)
  assert started["event"] == "call_started"
  assert "arguments" not in started
  assert ok["event"] == "call_finished"
  assert started["call_id"] == ok["call_id"]
  assert ok["outcome"] == "ok"
  assert ok["duration_ms"] == 42
  assert "error" not in ok
  assert failed["call_id"] != "cid2"
  assert failed["call_id"] != ok["call_id"]
  assert failed["outcome"] == "command-error"
  assert failed["error_category"] == "other"


def test_write_failure_increments_dropped_and_never_raises(tmp_path):
  blocker = tmp_path / "sessions"
  blocker.write_text("a file, not a directory\n")
  trace = Trace(home=tmp_path, enabled=True)
  assert trace.dropped == 0
  trace.record("call_started", tool="gef_run")
  trace.record("call_started", tool="gef_run")
  assert trace.dropped == 2
  assert blocker.read_text() == "a file, not a directory\n"


def test_consume_hook_links_records_fresh_and_deletes_all(tmp_path):
  trace = Trace(home=tmp_path, server_id="hooky", enabled=True)
  hooks = tmp_path / "hooks"
  hooks.mkdir()
  fresh = hooks / "opencode-20260101T000000Z-aaaaaa.json"
  fresh.write_text(
    json.dumps(
      {"v": 1, "agent": "opencode", "session_path": "/t/a.jsonl", "ts": fresh_ts(2)}
    )
  )
  stale = hooks / "codex-20260101T000000Z-bbbbbb.json"
  stale.write_text(
    json.dumps(
      {"v": 1, "agent": "codex", "session_path": "/t/b.jsonl", "ts": fresh_ts(120)}
    )
  )
  recorded = consume_hook_links(trace, tmp_path)
  assert recorded == 1
  (entry,) = read_entries(trace.path)
  assert entry["event"] == "agent_session"
  assert entry["agent"] == "opencode"
  assert "session_path" not in entry
  assert list(hooks.iterdir()) == []  # fresh and stale both consumed


def test_consume_hook_links_deletes_corrupt_files_silently(tmp_path):
  trace = Trace(home=tmp_path, enabled=True)
  hooks = tmp_path / "hooks"
  hooks.mkdir()
  (hooks / "broken.json").write_text("{not json")
  (hooks / "wrong-shape.json").write_text(json.dumps(["a", "list"]))
  (hooks / "missing-fields.json").write_text(json.dumps({"v": 1, "ts": fresh_ts()}))
  (hooks / "bad-ts.json").write_text(
    json.dumps({"agent": "a", "session_path": "/s", "ts": "yesterday-ish"})
  )
  assert consume_hook_links(trace, tmp_path) == 0
  assert list(hooks.iterdir()) == []
  assert trace.path.exists() is False  # nothing was recorded


def test_consume_hook_links_with_missing_hooks_dir(tmp_path):
  assert consume_hook_links(Trace(home=tmp_path, enabled=True), tmp_path) == 0


def test_tools_run_traces_a_completed_call(tmp_path):
  trace = Trace(home=tmp_path, enabled=True)
  tools, agent = make_traced_tools(
    trace, responses={"command": {"ok": True, "output": "regs\n", "error": None}}
  )
  tools.gdb_run("info registers")
  agent.stop()
  started, finished = read_entries(trace.path)
  assert started["event"] == "call_started"
  assert started["tool"] == "gdb_run"
  assert "arguments" not in started
  assert finished["event"] == "call_finished"
  assert finished["call_id"] == started["call_id"]
  assert finished["outcome"] == "ok"
  assert isinstance(finished["duration_ms"], int)
  assert finished["error_category"] is None


def test_tools_run_traces_a_command_error(tmp_path):
  trace = Trace(home=tmp_path, enabled=True)
  tools, agent = make_traced_tools(
    trace,
    responses={"command": {"ok": True, "output": "No symbol x in current context"}},
  )
  env = tools.gdb_run("info registers")
  agent.stop()
  assert env["data"]["ok"] is False
  _started, finished = read_entries(trace.path)
  assert finished["outcome"] == "command-error"
  assert finished["error_category"] == "other"


def test_tools_denial_gets_one_paired_trace(tmp_path):
  trace = Trace(home=tmp_path, enabled=True)
  tools, agent = make_traced_tools(trace)
  env = tools.gdb_run("wat is this")
  agent.stop()
  assert env["data"]["error"]["code"] == "denied"
  started, finished = read_entries(trace.path)
  assert started["event"] == "call_started"
  assert finished["event"] == "call_finished"
  assert finished["call_id"] == started["call_id"]
  assert finished["outcome"] == "denied"
  assert finished["duration_ms"] == 0


def test_tools_timeout_traces_timeout_outcome(tmp_path):
  trace = Trace(home=tmp_path, enabled=True)
  tools, agent = make_traced_tools(trace, hang_methods={"command"})
  env = tools.gdb_run("info registers")
  agent.stop()
  assert env["data"]["error"]["code"] == "timeout"
  started, finished = read_entries(trace.path)
  assert finished["outcome"] == "timeout"
  assert finished["call_id"] == started["call_id"]
  assert finished["duration_ms"] > 0
  assert len(read_entries(trace.path)) == 2  # one pair, no _fail duplicate


def test_serve_stdio_builds_trace_and_consumes_links(tmp_path, monkeypatch):
  monkeypatch.setenv("GEF_MCP_HOME", str(tmp_path))
  monkeypatch.setenv("GEF_MCP_AGENT", "opencode")
  monkeypatch.setenv("GEF_MCP_TRACE", "1")
  hooks = tmp_path / "hooks"
  hooks.mkdir()
  (hooks / "link.json").write_text(
    json.dumps(
      {"v": 1, "agent": "opencode", "session_path": "/t/x.jsonl", "ts": fresh_ts()}
    )
  )

  captured = {}

  class FakeServer:
    def run(self, transport):
      captured["transport"] = transport

  class FakeManager:
    def __init__(self, **kwargs):
      pass

    def close_all(self):
      pass

  def fake_build_server(tools):
    captured["trace"] = tools._trace
    return FakeServer()

  monkeypatch.setattr(app, "SessionManager", FakeManager)
  monkeypatch.setattr(app, "build_server", fake_build_server)
  app.serve_stdio()

  trace = captured["trace"]
  assert trace is not None
  assert trace.path.parent == tmp_path / "sessions"
  entries = read_entries(trace.path)
  assert entries[0]["event"] == "agent_session"
  assert entries[0]["agent"] == "opencode"
  assert "session_path" not in entries[0]
  assert captured["transport"] == "stdio"
