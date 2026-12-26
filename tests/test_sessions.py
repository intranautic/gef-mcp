import os
from pathlib import Path

import pytest

from gef_mcp.server.sessions import SessionManager
from tests.fake_agent import FakeAgent


def test_remote_attach_sets_current_and_close_leaves_no_session():
    agent = FakeAgent()
    agent.start()
    mgr = SessionManager(agent_path=Path("src/gef_mcp_agent.py"))
    session = mgr.attach_remote(agent.path, agent.token)
    assert session.kind == "remote"
    assert mgr.get() is session                      # current pointer
    assert mgr.get(session.id) is session
    mgr.close(session.id)
    with pytest.raises(KeyError):
        mgr.get(session.id)
    agent.stop()


def test_unknown_session_raises_keyerror():
    mgr = SessionManager(agent_path=Path("src/gef_mcp_agent.py"))
    with pytest.raises(KeyError):
        mgr.get("nope")


def test_a_failed_start_cleans_up_after_itself():
    from gef_mcp.server import provision
    from gef_mcp.server.sessions import SessionError

    mgr = SessionManager(agent_path=Path("/nonexistent/agent.py"), startup_timeout=2.0)
    with pytest.raises(SessionError) as exc:
        mgr.create_owned(program="/bin/true")

    session_id = exc.value.session_id
    assert mgr.sessions() == []
    home = provision.default_home()
    assert not (home / "tmp" / session_id).exists()
    assert not (home / "init" / f"{session_id}.gdb").exists()


@pytest.mark.integration
def test_owned_session_spawns_gdb_against_managed_gef():
    home = os.environ.get("GEF_MCP_TEST_HOME")
    mgr = SessionManager(home=Path(home) if home else None,
                         agent_path=Path("src/gef_mcp_agent.py").resolve())
    session = mgr.create_owned(program="/bin/true")
    try:
        state = session.client.request("state")
        assert state["gdb_version"]
        out = session.client.request("command", {"command": "gef help -n"})
        assert out["ok"] is True and "gef" in out["output"]
        entries = session.client.request("introspect")["entries"]
        assert len(entries) > 400                    # the fork's surface, not a stub
    finally:
        mgr.close_all()
