"""Trace: persistent JSONL session traces and hook-link consumption."""

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from gef_mcp.server import app
from gef_mcp.server.sessions import SessionManager
from gef_mcp.server.tools.meta import Tools
from gef_mcp.server.trace import Trace, consume_hook_links
from tests.fake_agent import FakeAgent


def read_entries(path: Path) -> list[dict]:
  return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def fresh_ts(minutes_ago: float = 1.0) -> str:
  moment = datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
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
  trace = Trace(home=tmp_path, server_id="abc123def456", agent="opencode")
  trace.record("hello", extra=7)
  assert trace.path == tmp_path / "sessions" / "abc123def456.jsonl"
  (entry,) = read_entries(trace.path)
  assert entry["v"] == 1
  assert entry["event"] == "hello"
  assert entry["server"] == "abc123def456"
  assert entry["agent"] == "opencode"
  assert entry["pid"] == os.getpid()
  assert entry["extra"] == 7
  datetime.fromisoformat(entry["ts"])  # parses as a timestamp


def test_file_created_lazily_on_first_record(tmp_path):
  trace = Trace(home=tmp_path, server_id="lazy01")
  assert not (tmp_path / "sessions").exists()
  trace.record("first")
  assert (tmp_path / "sessions" / "lazy01.jsonl").is_file()
  assert len(read_entries(trace.path)) == 1


def test_env_id_and_agent_are_respected(monkeypatch, tmp_path):
  monkeypatch.setenv("GEF_MCP_ID", "envseed")
  monkeypatch.setenv("GEF_MCP_AGENT", "claude-code")
  trace = Trace(home=tmp_path)
  trace.record("x")
  (entry,) = read_entries(trace.path)
  assert entry["server"] == "envseed"
  assert entry["agent"] == "claude-code"


def test_no_env_gives_generated_id_and_none_agent(monkeypatch, tmp_path):
  monkeypatch.delenv("GEF_MCP_ID", raising=False)
  monkeypatch.delenv("GEF_MCP_AGENT", raising=False)
  trace = Trace(home=tmp_path)
  assert len(trace.server_id) == 12
  trace.record("x")
  (entry,) = read_entries(trace.path)
  assert entry["server"] == trace.server_id
  assert entry["agent"] is None


def test_arguments_are_truncated_to_200_chars(tmp_path):
  trace = Trace(home=tmp_path)
  trace.call_started("cid", "gef_run", "x" * 500)
  (entry,) = read_entries(trace.path)
  assert entry["event"] == "call_started"
  assert entry["tool"] == "gef_run"
  assert entry["arguments"] == "x" * 200


def test_started_and_finished_pair_on_call_id(tmp_path):
  trace = Trace(home=tmp_path)
  trace.call_started("cid1", "gef_run", "heap chunks")
  trace.call_finished("cid1", "ok", 42)
  trace.call_finished("cid2", "command-error", 5, error="boom")
  started, ok, failed = read_entries(trace.path)
  assert started["event"] == "call_started"
  assert started["arguments"] == "heap chunks"
  assert ok["event"] == "call_finished"
  assert ok["call_id"] == "cid1"
  assert ok["outcome"] == "ok"
  assert ok["duration_ms"] == 42
  assert ok["error"] is None
  assert failed["call_id"] == "cid2"
  assert failed["outcome"] == "command-error"
  assert failed["error"] == "boom"


def test_write_failure_increments_dropped_and_never_raises(tmp_path):
  blocker = tmp_path / "sessions"
  blocker.write_text("a file, not a directory\n")
  trace = Trace(home=tmp_path)
  assert trace.dropped == 0
  trace.record("one")
  trace.record("two")
  assert trace.dropped == 2
  assert blocker.read_text() == "a file, not a directory\n"


def test_consume_hook_links_records_fresh_and_deletes_all(tmp_path):
  trace = Trace(home=tmp_path, server_id="hooky")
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
  assert entry["session_path"] == "/t/a.jsonl"
  assert list(hooks.iterdir()) == []  # fresh and stale both consumed


def test_consume_hook_links_deletes_corrupt_files_silently(tmp_path):
  trace = Trace(home=tmp_path)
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
  assert consume_hook_links(Trace(home=tmp_path), tmp_path) == 0


def test_tools_run_traces_a_completed_call(tmp_path):
  trace = Trace(home=tmp_path)
  tools, agent = make_traced_tools(
    trace, responses={"command": {"ok": True, "output": "regs\n", "error": None}}
  )
  tools.gdb_run("info registers")
  agent.stop()
  started, finished = read_entries(trace.path)
  assert started["event"] == "call_started"
  assert started["tool"] == "gdb_run"
  assert started["arguments"] == "info registers"
  assert finished["event"] == "call_finished"
  assert finished["call_id"] == started["call_id"]
  assert finished["outcome"] == "ok"
  assert isinstance(finished["duration_ms"], int)
  assert finished["error"] is None


def test_tools_run_traces_a_command_error(tmp_path):
  trace = Trace(home=tmp_path)
  tools, agent = make_traced_tools(
    trace,
    responses={"command": {"ok": True, "output": "No symbol x in current context"}},
  )
  env = tools.gdb_run("info registers")
  agent.stop()
  assert env["data"]["ok"] is False
  _started, finished = read_entries(trace.path)
  assert finished["outcome"] == "command-error"
  assert finished["error"] == "No symbol x in current context"


def test_tools_denial_gets_one_paired_trace(tmp_path):
  trace = Trace(home=tmp_path)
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
  trace = Trace(home=tmp_path)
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
  assert entries[0]["session_path"] == "/t/x.jsonl"
  assert captured["transport"] == "stdio"
