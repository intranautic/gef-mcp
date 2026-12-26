import pytest

from gef_mcp.server.client import AgentClient, AgentError
from tests.fake_agent import FakeAgent


def test_connect_returns_hello_and_request_returns_result():
    agent = FakeAgent()
    agent.start()
    client = AgentClient(agent.path, agent.token)
    hello = client.connect()
    assert hello["protocol"] == 1 and hello["agent"]["gdb_version"] == "17.1"
    assert client.request("command", {"command": "vmmap"})["output"] == "fake output"
    client.close()
    agent.stop()


def test_error_frame_raises_agent_error_with_detail():
    agent = FakeAgent(responses={"command": {"error": {"code": "precondition",
                                                      "message": "needs a running target",
                                                      "detail": {"requires_running": True}}}})
    agent.start()
    client = AgentClient(agent.path, agent.token)
    client.connect()
    with pytest.raises(AgentError) as exc:
        client.request("command", {"command": "heap chunks"})
    assert exc.value.code == "precondition"
    assert exc.value.detail == {"requires_running": True}
    client.close()
    agent.stop()


def test_events_do_not_block_a_pending_response():
    agent = FakeAgent(push_events=[{"kind": "stop", "data": {"reason": "SIGINT"}}])
    agent.start()
    client = AgentClient(agent.path, agent.token)
    client.connect()
    result = client.request("state")
    assert "gdb_version" in result
    client.close()
    agent.stop()


def test_wrong_token_is_rejected_at_connect():
    agent = FakeAgent()
    agent.start()
    client = AgentClient(agent.path, "not-the-token")
    with pytest.raises(AgentError) as exc:
        client.connect()
    assert exc.value.code == "auth"
    agent.stop()
