import hashlib
import os
from pathlib import Path

import pytest

from gef_mcp.server.sessions import SessionManager
from gef_mcp.server.tools.meta import Tools


def digest(path: Path):
  if not path.exists():
    return None
  if path.is_file():
    return hashlib.sha256(path.read_bytes()).hexdigest()
  h = hashlib.sha256()
  for item in sorted(path.rglob("*")):
    if item.is_file():
      h.update(str(item.relative_to(path)).encode())
      h.update(item.read_bytes())
  return h.hexdigest()


@pytest.mark.integration
def test_owned_session_can_start_and_step():
  # regression: owned GDBs launched by the manager aborted every resume
  # command ("Command aborted.") even with process-control granted
  from gef_mcp.server import policy

  mgr = SessionManager(
    agent_path=Path("src/gef_mcp_agent.py").resolve(),
    capabilities=frozenset(policy.OWNED_CAPABILITIES),
  )
  tools = Tools(mgr)
  try:
    tools.session_open(program="/bin/true")

    started = tools.gdb_run("starti", allow_mutation=True)
    assert started["data"]["ok"] is True, started["data"]

    def rip() -> str:
      out = tools.gdb_run("info registers rip")
      assert out["data"]["ok"] is True
      return out["data"]["output"]

    before = rip()
    stepped = tools.gdb_run("stepi", allow_mutation=True)
    assert stepped["data"]["ok"] is True, stepped["data"]
    assert rip() != before
  finally:
    mgr.close_all()


@pytest.mark.integration
def test_owned_session_end_to_end_and_user_config_untouched():
  watched = [
    Path.home() / ".gdbinit",
    Path.home() / ".gef.rc",
    Path.home() / ".gef",
    Path("/tmp/gef"),
  ]
  before = {str(p): digest(p) for p in watched}

  home = os.environ.get("GEF_MCP_TEST_HOME")
  mgr = SessionManager(
    home=Path(home) if home else None, agent_path=Path("src/gef_mcp_agent.py").resolve()
  )
  tools = Tools(mgr)
  try:
    opened = tools.session_open(program="/bin/true")
    assert opened["data"]["kind"] == "owned"

    state = tools.session_state()
    assert state["data"]["gdb_version"]
    assert state["session"]["mode"] in {"userspace", "none", "unknown"}

    # A command that needs no target is findable...
    found = tools.search_commands("checksec", limit=5)
    assert any(r["name"] == "checksec" for r in found["data"]["results"])

    # ...and the state filter really hides what cannot run yet.
    heap = tools.search_commands("heap chunks", limit=5)
    assert not any(r["name"] == "heap chunks" for r in heap["data"]["results"])

    detail = tools.command_detail("heap chunks")
    assert detail["data"]["preconditions"]["requires_running"] is True

    out = tools.gef_run("gef help -n")
    assert out["data"]["ok"] is True and out["data"]["bytes"] > 0

    denied = tools.gef_run("patch")
    assert denied["data"]["error"]["code"] == "mutate-target"
  finally:
    mgr.close_all()

  after = {str(p): digest(p) for p in watched}
  assert before == after, "owned session touched the user's GEF configuration"
