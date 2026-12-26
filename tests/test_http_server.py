"""Streamable HTTP transport: bind guard, token auth and an SDK handshake."""

from __future__ import annotations

import asyncio
import socket
import threading
import time

import pytest

from gef_mcp.server.http_server import serve_http

EXPECTED_TOOLS = [
  "gef_session_state",
  "gef_session_open",
  "gef_session_attach",
  "gef_session_list",
  "gef_session_close",
  "gef_search_commands",
  "gef_command_detail",
  "gef_run",
  "gdb_run",
  "gef_interrupt",
]

TEST_TOKEN = "pytest-loopback-token"


def _free_port() -> int:
  with socket.socket() as probe:
    probe.bind(("127.0.0.1", 0))
    return probe.getsockname()[1]


def _wait_ready(port: int, timeout: float = 15.0) -> None:
  deadline = time.monotonic() + timeout
  while time.monotonic() < deadline:
    with socket.socket() as probe:
      probe.settimeout(0.25)
      if probe.connect_ex(("127.0.0.1", port)) == 0:
        return
    time.sleep(0.05)
  raise AssertionError(f"http server on port {port} never became ready")


@pytest.fixture()
def http_port():
  """serve_http in a daemon thread; the test talks real HTTP to it."""
  port = _free_port()
  stop = threading.Event()
  thread = threading.Thread(
    target=serve_http,
    kwargs={
      "host": "127.0.0.1",
      "port": port,
      "token": TEST_TOKEN,
      "agent": "pytest",
      "shutdown_event": stop,
    },
    daemon=True,
  )
  thread.start()
  _wait_ready(port)
  yield port
  stop.set()
  thread.join(timeout=15)
  assert not thread.is_alive(), "serve_http did not stop on shutdown_event"


@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.1.10", "::", "example.com"])
def test_refuses_non_loopback_bind(host):
  # the guard fires before any socket work: nothing binds, no manager is built
  with pytest.raises(SystemExit, match="loopback"):
    serve_http(host=host)


def test_handshake_with_token_lists_all_tools(http_port):
  names = asyncio.run(_list_tools(http_port, TEST_TOKEN))
  assert len(names) == len(EXPECTED_TOOLS)
  assert sorted(names) == sorted(EXPECTED_TOOLS)


def test_rejects_missing_and_wrong_token_with_401(http_port):
  assert asyncio.run(_post_initialize(http_port, token=None)) == 401
  assert asyncio.run(_post_initialize(http_port, token="not-the-token")) == 401


async def _list_tools(port: int, token: str) -> list[str]:
  from mcp.client.session import ClientSession
  from mcp.client.streamable_http import streamable_http_client
  from mcp.shared._httpx_utils import create_mcp_http_client

  http = create_mcp_http_client(headers={"Authorization": f"Bearer {token}"})
  async with (
    http,
    asyncio.timeout(15.0),
    streamable_http_client(f"http://127.0.0.1:{port}/mcp", http_client=http) as (
      read,
      write,
    ),
    ClientSession(read, write) as session,
  ):
    await session.initialize()
    tools = await session.list_tools()
    return [tool.name for tool in tools.tools]


async def _post_initialize(port: int, *, token: str | None) -> int:
  """Raw initialize POST without auth must bounce at the HTTP layer."""
  import httpx2

  headers = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
  }
  if token is not None:
    headers["Authorization"] = f"Bearer {token}"
  body = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
      "protocolVersion": "2025-03-26",
      "capabilities": {},
      "clientInfo": {"name": "gef-mcp-tests", "version": "0.0.0"},
    },
  }
  async with asyncio.timeout(10.0):
    async with httpx2.AsyncClient() as client:
      response = await client.post(
        f"http://127.0.0.1:{port}/mcp", json=body, headers=headers
      )
      return response.status_code
