"""Tests for the agent-hook link files (<home>/hooks/*.json)."""

import json
import os
import re
import stat
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from gef_mcp.server import hooks


@pytest.fixture(autouse=True)
def enable_test_history(monkeypatch):
  monkeypatch.setenv("GEF_MCP_TRACE", "1")


def _raw_link(home: Path, name: str, body: str) -> Path:
  path = home / "hooks" / name
  path.parent.mkdir(parents=True, exist_ok=True)
  path.write_text(body)
  return path


def test_record_writes_exact_shape_with_0600(tmp_path):
  home = tmp_path / "home"
  path = hooks.record(agent="claude", session_path="/tmp/transcript.jsonl", home=home)
  assert path.parent == home / "hooks"
  text = path.read_text()
  assert text.endswith("\n")
  data = json.loads(text)
  assert set(data) == {"v", "agent", "session_path", "ts"}
  assert data["v"] == 1
  assert data["agent"] == "claude"
  assert data["session_path"] == "/tmp/transcript.jsonl"
  ts = datetime.fromisoformat(data["ts"])
  assert ts.tzinfo is not None
  assert datetime.now(UTC) - ts < timedelta(minutes=1)
  assert stat.S_IMODE(path.stat().st_mode) == 0o600
  assert json.dumps(data, indent=2) + "\n" == text


def test_record_filename_pattern(tmp_path):
  path = hooks.record(agent="codex", session_path="x", home=tmp_path)
  assert re.fullmatch(r"codex-\d{8}T\d{6}Z-[0-9a-f]{6}\.json", path.name)


def test_record_lowercases_the_agent(tmp_path):
  path = hooks.record(agent="Claude", session_path="x", home=tmp_path)
  assert path.name.startswith("claude-")
  assert json.loads(path.read_text())["agent"] == "claude"


def test_record_accepts_a_not_yet_existing_session_path(tmp_path):
  later = tmp_path / "later" / "transcript.jsonl"
  path = hooks.record(agent="claude", session_path=str(later), home=tmp_path)
  assert json.loads(path.read_text())["session_path"] == str(later)
  assert not later.exists()


def test_record_sweeps_stale_links_first(tmp_path):
  old = hooks.record(agent="claude", session_path="old", home=tmp_path)
  fresh = hooks.record(agent="codex", session_path="fresh", home=tmp_path)
  stale = time.time() - 2 * 3600
  os.utime(old, (stale, stale))
  newest = hooks.record(agent="gemini", session_path="new", home=tmp_path)
  assert not old.exists()
  assert fresh.exists() and newest.exists()


def test_sweep_deletes_links_older_than_an_hour(tmp_path):
  old = hooks.record(agent="claude", session_path="old", home=tmp_path)
  keep = hooks.record(agent="claude", session_path="keep", home=tmp_path)
  stale = time.time() - 2 * 3600
  os.utime(old, (stale, stale))
  assert hooks.sweep(home=tmp_path) == 1
  assert not old.exists()
  assert keep.exists()


def test_sweep_uses_the_ts_field(tmp_path):
  # a link whose ts says it is stale is swept even with a fresh mtime
  ts = (datetime.now(UTC) - timedelta(hours=2)).isoformat()
  body = (
    json.dumps({"v": 1, "agent": "claude", "session_path": "old", "ts": ts}, indent=2)
    + "\n"
  )
  old = _raw_link(tmp_path, "claude-old.json", body)
  assert hooks.sweep(home=tmp_path) == 1
  assert not old.exists()


def test_sweep_deletes_corrupt_link_files(tmp_path):
  corrupt = _raw_link(tmp_path, "claude-bad.json", "{not json")
  assert hooks.sweep(home=tmp_path) == 1
  assert not corrupt.exists()


def test_sweep_corrupt_ts_falls_back_to_mtime(tmp_path):
  body = (
    json.dumps(
      {
        "v": 1,
        "agent": "claude",
        "session_path": "x",
        "ts": "not-a-timestamp",
      },
      indent=2,
    )
    + "\n"
  )
  fresh = _raw_link(tmp_path, "claude-fresh.json", body)
  stale = _raw_link(tmp_path, "claude-stale.json", body)
  old = time.time() - 2 * 3600
  os.utime(stale, (old, old))
  assert hooks.sweep(home=tmp_path) == 1
  assert not stale.exists()
  assert fresh.exists()


def test_sweep_without_a_hooks_directory_is_zero(tmp_path):
  assert hooks.sweep(home=tmp_path / "nothing") == 0


def test_list_links_round_trips(tmp_path):
  first = hooks.record(agent="claude", session_path="a", home=tmp_path)
  second = hooks.record(agent="codex", session_path="b", home=tmp_path)
  _raw_link(tmp_path, "junk.json", "garbage")
  links = hooks.list_links(home=tmp_path)
  by_agent = {link["agent"]: link for link in links}
  assert set(by_agent) == {"claude", "codex"}
  assert by_agent["claude"]["session_path"] == "a"
  assert by_agent["codex"]["session_path"] == "b"
  assert by_agent["claude"].get("v") == 1
  assert {first.name, second.name} <= {
    path.name for path in (tmp_path / "hooks").iterdir()
  }


@pytest.mark.parametrize(
  "agent",
  ["", "Claude Code", "claude_code", "../escape", "claude/code", "späte"],
)
def test_invalid_agent_names_raise(tmp_path, agent):
  with pytest.raises(ValueError):
    hooks.record(agent=agent, session_path="x", home=tmp_path)


def test_empty_session_path_raises(tmp_path):
  with pytest.raises(ValueError):
    hooks.record(agent="claude", session_path="", home=tmp_path)


def test_default_home_env_override(monkeypatch):
  monkeypatch.setenv("GEF_MCP_HOME", "/tmp/custom-gef-home")
  assert hooks.default_home() == Path("/tmp/custom-gef-home")
  monkeypatch.delenv("GEF_MCP_HOME", raising=False)
  assert hooks.default_home() == Path.home() / ".local" / "share" / "gef-mcp"
