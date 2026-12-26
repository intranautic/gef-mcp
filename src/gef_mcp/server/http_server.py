"""Streamable HTTP transport: loopback-only serving with bearer-token auth.

`gef-mcp http` runs the same MCP server as stdio over the SDK's Streamable
HTTP transport. Two hard rules keep the debugging surface local-only:
the server refuses non-loopback binds outright, and every HTTP request must
carry the access token (Authorization: Bearer, or X-gefmcp-token as a
fallback for clients that cannot set headers). The SDK transport itself has
no auth hook, so the middleware below wraps the ASGI app it exposes.
"""

from __future__ import annotations

import asyncio
import os
import secrets
import threading
from pathlib import Path

from gef_mcp.server.app import (
  build_server,
  capabilities_from_env,
  default_agent_path,
  default_artifacts_root,
  default_home,
)
from gef_mcp.server.sessions import SessionManager
from gef_mcp.server.tools.meta import Tools
from gef_mcp.server.trace import Trace, consume_hook_links

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
TOKEN_HEADER = "x-gefmcp-token"
ENDPOINT_PATH = "/mcp"


def _ensure_loopback(host: str) -> None:
  """Refuse to serve anywhere but the local machine."""
  if host not in LOOPBACK_HOSTS:
    raise SystemExit(
      f"gef-mcp http: refusing non-loopback bind to {host!r}; "
      "the debugging endpoint is local-only, bind one of: "
      + ", ".join(sorted(LOOPBACK_HOSTS))
    )


def _supplied_token(headers) -> str | None:
  """Token from Authorization: Bearer, else the X-gefmcp-token fallback."""
  bearer: str | None = None
  header_token: str | None = None
  for name, value in headers:
    lower = name.decode("latin-1").lower()
    if lower == "authorization" and bearer is None:
      raw = value.decode("latin-1").strip()
      if raw[:7].lower() == "bearer ":
        bearer = raw[7:].strip()
    elif lower == TOKEN_HEADER and header_token is None:
      header_token = value.decode("latin-1").strip()
  return bearer or header_token


async def _deny(send) -> None:
  body = b'{"error": "unauthorized: missing or invalid access token"}'
  await send(
    {
      "type": "http.response.start",
      "status": 401,
      "headers": [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("latin-1")),
        (b"www-authenticate", b"Bearer"),
        (b"cache-control", b"no-store"),
      ],
    }
  )
  await send({"type": "http.response.body", "body": body})


class _TokenAuth:
  """Minimal ASGI middleware: no route is reachable without the token."""

  def __init__(self, app, token: str) -> None:
    self._app = app
    self._token = token.encode("utf-8")

  async def __call__(self, scope, receive, send) -> None:
    if scope["type"] != "http":
      await self._app(scope, receive, send)
      return
    supplied = _supplied_token(scope.get("headers") or ())
    if supplied is None or not secrets.compare_digest(
      supplied.encode("utf-8"), self._token
    ):
      await _deny(send)
      return
    await self._app(scope, receive, send)


def _bound_port(server) -> int | None:
  """The port uvicorn actually bound (resolves port 0 once listening)."""
  for listener in getattr(server, "servers", ()) or ():
    for sock in getattr(listener, "sockets", ()) or ():
      name = sock.getsockname()
      if len(name) >= 2:
        return int(name[1])
  return None


async def _serve(
  app, host: str, port: int, *, on_started=None, shutdown_event=None
) -> None:
  """Drive uvicorn so callers can stop it by event (tests) or Ctrl-C (CLI)."""
  import uvicorn

  config = uvicorn.Config(
    app,
    host=host,
    port=port,
    log_level="warning",
    timeout_graceful_shutdown=5,
  )
  server = uvicorn.Server(config)
  serve_task = asyncio.create_task(server.serve())
  while not server.started and not serve_task.done():
    await asyncio.sleep(0.02)
  if serve_task.done():
    await serve_task  # surface startup failures instead of hanging silently
    return
  if on_started is not None:
    on_started(_bound_port(server) or port)
  if shutdown_event is None:
    await serve_task  # uvicorn handles SIGINT/SIGTERM in the main thread
    return

  async def _watch() -> None:
    while not shutdown_event.is_set():
      await asyncio.sleep(0.05)
    server.should_exit = True

  watcher = asyncio.create_task(_watch())
  try:
    await serve_task
  finally:
    watcher.cancel()


def serve_http(
  host: str = "127.0.0.1",
  port: int = 8765,
  token: str | None = None,
  agent: str | None = None,
  *,
  shutdown_event: threading.Event | None = None,
) -> None:
  """Serve the MCP server over Streamable HTTP on loopback (blocking).

  Mirrors serve_stdio: same session manager, capabilities and tool set.
  With token=None a fresh token is generated and printed; a supplied token
  is never printed. KeyboardInterrupt shuts down cleanly and silently.
  """
  _ensure_loopback(host)
  generated = token is None
  if generated:
    token = secrets.token_hex(16)
  assert token is not None

  artifacts = os.environ.get("GEF_MCP_ARTIFACTS") or str(default_artifacts_root())
  try:
    Path(artifacts).mkdir(parents=True, exist_ok=True)
  except OSError:
    pass
  manager = SessionManager(
    agent_path=default_agent_path(), capabilities=capabilities_from_env()
  )
  home = default_home()
  trace = Trace(home=home, agent=agent or os.environ.get("GEF_MCP_AGENT"))
  try:
    consume_hook_links(trace, home)
  except (OSError, ValueError):
    pass  # startup tracing must never take the server down
  tools = Tools(
    manager, artifacts_root=Path(artifacts) if artifacts else None, trace=trace
  )
  server = build_server(tools)
  app = _TokenAuth(server.streamable_http_app(host=host), token)

  agent_note = agent or "unspecified"

  def _announce(bound: int) -> None:
    # flush: under nohup/background the stdout pipe is not a tty, and an
    # unflushed announce hides the bind address and generated token from the
    # operator's log until process exit
    print(
      f"gef-mcp http: serving http://{host}:{bound}{ENDPOINT_PATH} (agent: {agent_note})",
      flush=True,
    )
    if generated:
      print(f"gef-mcp http: generated access token: {token}", flush=True)

  try:
    if port:
      _announce(port)
    asyncio.run(
      _serve(
        app,
        host,
        port,
        on_started=None if port else _announce,
        shutdown_event=shutdown_event,
      )
    )
  except KeyboardInterrupt:
    pass
  finally:
    trace.close()
    manager.close_all()
