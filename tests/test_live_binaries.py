"""Live-binary regression matrix against real local targets.

Each parametrized case opens an owned session on a real binary and walks
the read-only recon surface. The cases skip (not fail) when gdb or the
target binary is missing, so the suite stays portable; they never send
exploit payloads and never read flag files.
"""

import shutil
from pathlib import Path

import pytest

from gef_mcp.server.sessions import SessionManager
from gef_mcp.server.tools.meta import Tools

TARGETS = [
  "/home/folly/ctf/pwnable.tw/start/start",
  "/home/folly/ctf/pwnable.tw/calc/calc",
  "/home/folly/ctf/pwnable.tw/hacknote/hacknote",
  "/home/folly/ctf/pwnable.tw/orw/orw",
]


def _skip_reason(path: str) -> str | None:
  """Why this live case cannot run here, or None when it can."""
  if shutil.which("gdb") is None:
    return "gdb is not installed"
  if not Path(path).exists():
    return f"target binary missing: {path}"
  return None


@pytest.mark.integration
@pytest.mark.parametrize("target", TARGETS)
def test_live_binary_recon_matrix(target):
  reason = _skip_reason(target)
  if reason:
    pytest.skip(reason)

  from gef_mcp.server import policy

  mgr = SessionManager(
    agent_path=Path("src/gef_mcp_agent.py").resolve(),
    capabilities=frozenset(policy.OWNED_CAPABILITIES),
  )
  tools = Tools(mgr)
  try:
    opened = tools.session_open(program=target)
    assert opened["data"]["session"]

    # loaded-but-not-running must be reported as such, with arch/mode present
    state = tools.session_state()
    assert "arch" in state["session"] and "mode" in state["session"]
    assert state["session"]["executable_loaded"] is True
    assert state["session"]["target_present"] is False

    checksec = tools.gef_run(f"checksec -f {target}")
    assert checksec["data"]["ok"] is True, checksec["data"]
    assert "Canary" in checksec["data"]["output"]

    found = tools.search_commands("checksec", limit=5)
    assert any(r["name"] == "checksec" for r in found["data"]["results"])

    detail = tools.command_detail("heap chunks")
    assert detail["data"]["preconditions"]["requires_running"] is True
  finally:
    mgr.close_all()
  assert mgr.sessions() == []


def test_missing_target_yields_a_skip_not_an_error():
  # the skip logic itself: a nonexistent path always yields a reason, and a
  # parametrized case built on it would skip rather than raise
  assert _skip_reason("/nonexistent/nope") is not None


def test_missing_gdb_yields_a_skip(monkeypatch):
  real_which = shutil.which
  monkeypatch.setattr(
    shutil, "which", lambda name: None if name == "gdb" else real_which(name)
  )
  assert _skip_reason("/bin/true") == "gdb is not installed"
