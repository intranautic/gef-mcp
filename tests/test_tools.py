import importlib.metadata
import json
import threading

from gef_mcp.server import provision
from gef_mcp.server.client import AgentError
from gef_mcp.server.provision import ProvisionError
from gef_mcp.server.sessions import SessionError, SessionManager
from gef_mcp.server.tools.meta import Tools
from tests.fake_agent import FakeAgent

ENTRIES = [
  {
    "name": "heap chunks",
    "aliases": ["chunks"],
    "category": "05-a. Heap - Glibc",
    "summary": "Show heap chunks.",
    "doc": "",
    "example": "",
    "note": "",
    "syntax": "",
    "schema": {"type": "object", "properties": {}},
    "preconditions": {
      "requires_running": True,
      "requires_kernel": False,
      "requires_arch_set": False,
      "required_modes": [],
      "excluded_modes": [],
      "required_archs": [],
      "excluded_archs": [],
      "modules": [],
      "timeout": None,
    },
  },
  {
    "name": "patch",
    "aliases": [],
    "category": "03-d. Memory - Patch",
    "summary": "Patch memory.",
    "doc": "",
    "example": "",
    "note": "",
    "syntax": "",
    "schema": {"type": "object", "properties": {}},
    "preconditions": {
      "requires_running": True,
      "requires_kernel": False,
      "requires_arch_set": False,
      "required_modes": [],
      "excluded_modes": [],
      "required_archs": [],
      "excluded_archs": [],
      "modules": [],
      "timeout": None,
    },
  },
]


def make_tools(
  responses=None, capabilities=frozenset({"read"}), state=None, entries=None
):
  agent = FakeAgent(
    responses=responses or {},
    entries=ENTRIES if entries is None else entries,
    state=state
    if state is not None
    else {
      "gdb_version": "17.1",
      "mode": "userspace",
      "arch": "x86_64",
      "running": True,
      "kernel": False,
    },
  )
  agent.start()
  mgr = SessionManager(agent_path=None, capabilities=capabilities)
  session = mgr.attach_remote(agent.path, agent.token, capabilities=capabilities)
  return Tools(mgr), agent, session


def test_session_state_envelope():
  tools, agent, session = make_tools()
  env = tools.session_state()
  assert env["data"] == {"session": session.id, "kind": "remote"}
  assert env["session"]["gdb_version"] == "17.1"
  assert env["session"]["mode"] == "userspace"
  assert env["hints"] == []
  agent.stop()


def test_search_commands_returns_ranked_entries_without_schema():
  tools, agent, session = make_tools()
  env = tools.search_commands("heap chunks")
  assert env["data"]["results"][0]["name"] == "heap chunks"
  # schema moved to command_detail; search results stay discovery-sized
  assert "schema" not in env["data"]["results"][0]
  assert "schema" in tools.command_detail("heap chunks")["data"]
  agent.stop()


def test_command_detail_resolves_alias_and_reports_unknown():
  tools, agent, session = make_tools()
  assert tools.command_detail("chunks")["data"]["name"] == "heap chunks"
  unknown = tools.command_detail("nope")
  assert unknown["data"]["error"]["code"] == "unknown-command"
  agent.stop()


def test_gef_run_is_read_only_by_default():
  tools, agent, session = make_tools()
  ok = tools.gef_run("heap chunks")
  assert ok["data"]["ok"] is True
  denied = tools.gef_run("patch")
  assert denied["data"]["error"]["code"] == "mutate-target"
  assert "allow_mutation" in denied["data"]["error"]["message"]
  agent.stop()


def test_gef_run_allows_mutation_with_opt_in_and_capability():
  tools, agent, session = make_tools(capabilities=frozenset({"read", "mutate-target"}))
  allowed = tools.gef_run("patch", allow_mutation=True)
  assert allowed["data"]["ok"] is True
  agent.stop()


def test_gdb_run_denies_unknown_verbs_and_host_verbs():
  tools, agent, session = make_tools()
  assert tools.gdb_run("x/16i $pc")["data"]["ok"] is True
  assert tools.gdb_run("frobnicate")["data"]["error"]["code"] == "denied"
  assert tools.gdb_run("shell ls")["data"]["error"]["code"] == "host"
  agent.stop()


def test_oversized_output_is_capped_and_flagged():
  big = {"ok": True, "output": "a" * 500_000, "error": None}
  tools, agent, session = make_tools(responses={"command": big})
  env = tools.gef_run("heap chunks")
  assert env["truncated"] is True
  assert env["data"]["bytes"] == 200_000
  agent.stop()


def test_gef_run_output_hides_progress_bar_frames():
  spam = "kmod\r  0%| scanning\r100%| done\nmodule X at 0xffffffff93400000\n"
  tools, agent, _session = make_tools(
    responses={"command": {"ok": True, "output": spam, "error": None}}
  )
  env = tools.gef_run("heap chunks")
  assert env["data"]["output"] == "100%| done\nmodule X at 0xffffffff93400000\n"
  agent.stop()


def test_remote_session_can_write_with_per_call_opt_in():
  # attach through the tool surface (no explicit capabilities argument):
  # the session must inherit the server grant, still gated per call
  agent = FakeAgent(
    entries=ENTRIES,
    state={
      "gdb_version": "17.1",
      "mode": "userspace",
      "arch": "x86_64",
      "running": True,
      "kernel": False,
    },
  )
  agent.start()
  try:
    mgr = SessionManager(
      agent_path=None, capabilities=frozenset({"read", "mutate-target"})
    )
    tools = Tools(mgr)
    attached = tools.session_attach(agent.path, agent.token)
    sid = attached["data"]["session"]
    assert tools.gef_run("patch", session=sid)["data"]["error"]["code"] == (
      "mutate-target"
    )  # per-call opt-in still required
    assert (
      tools.gef_run("patch", allow_mutation=True, session=sid)["data"]["ok"] is True
    )
  finally:
    agent.stop()


def test_tools_without_session_return_teaching_error():
  mgr = SessionManager(agent_path=None)
  tools = Tools(mgr)
  for call in (
    lambda: tools.gdb_run("x/1i $pc"),
    lambda: tools.gef_run("heap chunks"),
    lambda: tools.session_state(),
    lambda: tools.interrupt(),
  ):
    env = call()
    assert env["data"]["error"]["code"] == "no-session"
    assert "gef_session_open" in env["data"]["error"]["message"]


def test_run_flags_gdb_error_text_even_when_agent_says_ok():
  # an older agent (or one that did not raise) must not produce ok:true for a
  # breakpoint that was never set
  output = 'Function "__libc_start_main" not defined.\n'
  tools, agent, session = make_tools(
    responses={"command": {"ok": True, "output": output, "error": None}}
  )
  env = tools.gdb_run("break __libc_start_main")
  assert env["data"]["ok"] is False
  assert env["data"]["status"] == "command-error"
  assert "not defined" in env["data"]["error"]
  assert env["hints"]
  agent.stop()


def test_run_hint_names_uninsertable_breakpoint():
  # a PIE file offset used as an absolute address cannot be inserted, and
  # the stale breakpoint then aborts every later resume command
  tools, agent, session = make_tools(
    responses={
      "command": {
        "ok": True,
        "output": "Warning:\nCannot insert breakpoint 1.\nCannot access memory at address 0x2db0\n",
        "error": None,
      }
    },
    capabilities=frozenset({"read", "process-control"}),
  )
  env = tools.gdb_run("run", allow_mutation=True)
  assert any("breakpoint" in h for h in env["hints"])
  agent.stop()


def test_session_attach_list_and_close():
  agent = FakeAgent(
    entries=ENTRIES,
    state={
      "gdb_version": "17.1",
      "mode": "userspace",
      "arch": "x86_64",
      "running": True,
      "kernel": False,
    },
  )
  agent.start()
  tools = Tools(SessionManager(agent_path=None))
  try:
    attached = tools.session_attach(agent.path, agent.token)
    session_id = attached["data"]["session"]
    assert attached["data"]["kind"] == "remote"
    assert attached["session"]["gdb_version"] == "17.1"

    listed = tools.session_list()
    assert any(entry["id"] == session_id for entry in listed["data"]["sessions"])

    closed = tools.session_close(session_id)
    assert closed["data"]["closed"] == session_id
    assert tools.session_list()["data"]["sessions"] == []
  finally:
    agent.stop()


def test_gef_run_always_sends_a_timeout():
  tools, agent, session = make_tools()
  try:
    tools.gef_run("heap chunks")
    method, params = agent.requests[-1]
    assert method == "command"
    assert params["timeout"] > 0
  finally:
    agent.stop()


def test_gef_run_reports_a_hang_and_cancels_it():
  from gef_mcp.server.sessions import SessionManager
  from tests.fake_agent import FakeAgent

  agent = FakeAgent(
    entries=ENTRIES, state={"gdb_version": "17.1"}, hang_methods=("command",)
  )
  agent.start()
  mgr = SessionManager(agent_path=None)
  mgr.attach_remote(agent.path, agent.token)
  tools = Tools(mgr, default_timeout=0.2, timeout_grace=0.3)
  try:
    env = tools.gef_run("heap chunks")
    assert env["data"]["error"]["code"] == "timeout"
    assert agent.cancel_calls >= 1
  finally:
    agent.stop()


def test_interrupt_cancels_the_agent():
  tools, agent, session = make_tools()
  try:
    env = tools.interrupt()
    assert env["data"]["cancelled"] is True
    assert agent.cancel_calls == 1
  finally:
    agent.stop()


def test_search_is_paginated_and_long_fields_are_capped():
  from gef_mcp.server.sessions import SessionManager
  from tests.fake_agent import FakeAgent

  long_entry = dict(ENTRIES[0])
  long_entry["doc"] = "x" * 10_000
  agent = FakeAgent(
    entries=[long_entry, dict(ENTRIES[1])],
    state={
      "gdb_version": "17.1",
      "mode": "userspace",
      "arch": "x86_64",
      "running": True,
      "kernel": False,
    },
  )
  agent.start()
  mgr = SessionManager(agent_path=None)
  mgr.attach_remote(agent.path, agent.token)
  tools = Tools(mgr)
  try:
    page = tools.search_commands("heap", limit=1, offset=0)
    assert page["data"]["total"] >= 1
    assert len(page["data"]["results"]) <= 1
    assert "has_more" in page["data"]

    detail = tools.command_detail("heap chunks")
    assert len(detail["data"]["doc"]) <= 2000
    assert detail["truncated"] is True
  finally:
    agent.stop()


def test_catalog_is_not_refetched_while_the_version_is_unchanged():
  from gef_mcp.server.sessions import SessionManager
  from tests.fake_agent import FakeAgent

  agent = FakeAgent(
    entries=ENTRIES,
    state={
      "gdb_version": "17.1",
      "mode": "userspace",
      "arch": "x86_64",
      "running": True,
      "kernel": False,
    },
  )
  agent.start()
  mgr = SessionManager(agent_path=None)
  mgr.attach_remote(agent.path, agent.token)
  tools = Tools(mgr)
  try:
    tools.search_commands("heap")
    tools.search_commands("heap")
    tools.command_detail("heap chunks")
    assert agent.introspect_calls == 1
  finally:
    agent.stop()


def test_default_agent_path_prefers_the_repository_shim():
  from gef_mcp.server.app import default_agent_path

  path = default_agent_path()
  assert path.name == "gef_mcp_agent.py"
  assert path.exists()


def test_default_agent_path_falls_back_to_the_installed_module(monkeypatch, tmp_path):
  import importlib.util
  import types

  from gef_mcp.server import app

  installed = tmp_path / "site-packages" / "gef_mcp_agent.py"
  installed.parent.mkdir(parents=True)
  installed.write_text("# shim\n")

  monkeypatch.setattr(app, "_repo_agent_path", lambda: tmp_path / "missing.py")
  monkeypatch.setattr(
    importlib.util,
    "find_spec",
    lambda name: (
      types.SimpleNamespace(origin=str(installed)) if name == "gef_mcp_agent" else None
    ),
  )
  assert app.default_agent_path() == installed


def test_build_server_registers_the_tools():
  import asyncio

  from gef_mcp.server.app import INSTRUCTIONS, build_server

  tools, agent, session = make_tools()
  try:
    server = build_server(tools)
    names = {tool.name for tool in asyncio.run(server.list_tools())}
    assert names == {
      "gef_session_state",
      "gef_search_commands",
      "gef_command_detail",
      "gef_run",
      "gdb_run",
      "gef_session_open",
      "gef_session_attach",
      "gef_session_list",
      "gef_session_close",
      "gef_interrupt",
    }
    assert "gef_search_commands" in INSTRUCTIONS
  finally:
    agent.stop()


_STOPPED_STATE = {
  "gdb_version": "17.1",
  "mode": "userspace",
  "arch": "x86_64",
  "running": False,
  "kernel": False,
}


def test_session_open_reports_structured_error_instead_of_raising():
  mgr = SessionManager(agent_path=None)
  tools = Tools(mgr)
  env = tools.session_open(program="/bin/true")
  assert env["data"]["error"]["code"] == "session-start-failed"
  assert "gdb" in env["data"]["error"]["message"]
  assert env["hints"]
  assert mgr.sessions() == []


def test_session_open_reports_provision_failure():
  class FailingManager:
    def create_owned(self, program=None, args=None):
      raise ProvisionError(
        "git clone failed: fatal: could not read from /srv/private/gef.git"
      )

  env = Tools(FailingManager()).session_open()
  assert env["data"]["error"]["code"] == "provision-failed"
  message = env["data"]["error"]["message"]
  assert "/srv/private" not in message
  assert "ProvisionError" in message
  assert env["hints"]


def test_session_open_error_never_echoes_paths():
  class LeakyManager:
    def create_owned(self, program=None, args=None):
      raise SessionError(
        "could not start gdb: [Errno 2] No such file or directory: "
        "'/home/secret/.local/share/gef/s1/gdb'"
      )

  env = Tools(LeakyManager()).session_open(program="/bin/true")
  message = env["data"]["error"]["message"]
  assert "/home/secret" not in message
  assert "SessionError" in message
  assert "could not start gdb" in message


def test_session_attach_reports_structured_error_instead_of_raising():
  tools = Tools(SessionManager(agent_path=None))
  env = tools.session_attach("/tmp/definitely-not-here.sock", "tok")
  assert env["data"]["error"]["code"] == "attach-failed"
  message = env["data"]["error"]["message"]
  assert "/tmp/definitely-not-here.sock" not in message
  assert env["hints"]


def test_session_attach_agent_error_is_structured_and_scrubbed():
  class RejectingManager:
    def attach_remote(self, socket_path, token):
      raise AgentError(
        "handshake", "token rejected; token=secret123 path=/home/priv/s.sock"
      )

  env = Tools(RejectingManager()).session_attach("/tmp/x.sock", "tok")
  assert env["data"]["error"]["code"] == "attach-failed"
  message = env["data"]["error"]["message"]
  assert "/home/priv" not in message
  assert "secret123" not in message


def test_search_commands_add_next_state_change_to_unavailable():
  tools, agent, _session = make_tools(state=_STOPPED_STATE)
  env = tools.search_commands("heap chunks")
  unavailable = {u["name"]: u for u in env["data"]["unavailable"]}
  assert unavailable["heap chunks"]["unavailable_reason"] == (
    "requires a running target (run/continue to a stop first)"
  )
  assert unavailable["heap chunks"]["next_state_change"] == (
    "run the target to a stop (starti/run/continue) then retry"
  )
  assert all("next_state_change" not in r for r in env["data"]["results"])
  agent.stop()


def test_next_state_change_names_the_required_mode():
  kernel_entry = {
    "name": "kwalk rbtree",
    "aliases": [],
    "category": "06-g. Qemu-system/KGDB Cooperation",
    "summary": "Walk a kernel rbtree.",
    "doc": "",
    "example": "",
    "note": "",
    "syntax": "",
    "schema": {"type": "object", "properties": {}},
    "preconditions": {
      "requires_running": True,
      "requires_kernel": False,
      "requires_arch_set": False,
      "required_modes": ["qemu-system", "kgdb"],
      "excluded_modes": [],
      "required_archs": [],
      "excluded_archs": [],
      "modules": [],
      "timeout": None,
    },
  }
  tools, agent, _session = make_tools(entries=[kernel_entry])
  env = tools.search_commands("kwalk rbtree")
  entry = env["data"]["unavailable"][0]
  assert entry["next_state_change"] == (
    "open a session in qemu-system or kgdb mode (current mode: userspace)"
  )
  agent.stop()


def test_command_detail_reports_blocker_and_next_state_change():
  tools, agent, _session = make_tools(state=_STOPPED_STATE)
  detail = tools.command_detail("heap chunks")
  assert detail["data"]["preconditions"]["requires_running"] is True
  assert detail["data"]["unavailable_reason"] == (
    "requires a running target (run/continue to a stop first)"
  )
  assert detail["data"]["next_state_change"] == (
    "run the target to a stop (starti/run/continue) then retry"
  )

  # an available entry stays free of the unavailability fields
  agent.state["running"] = True
  available = tools.command_detail("heap chunks")
  assert "unavailable_reason" not in available["data"]
  assert "next_state_change" not in available["data"]
  agent.stop()


def test_concurrent_gef_run_calls_over_one_session_both_succeed():
  tools, agent, _session = make_tools()
  try:
    barrier = threading.Barrier(2)
    results = []

    def call():
      barrier.wait()
      results.append(tools.gef_run("heap chunks"))

    threads = [threading.Thread(target=call) for _ in range(2)]
    for thread in threads:
      thread.start()
    for thread in threads:
      thread.join(timeout=30)
    assert len(results) == 2
    for env in results:
      assert env["data"]["ok"] is True, env["data"]
  finally:
    agent.stop()


def test_unexpected_exception_returns_internal_error_envelope():
  tools, agent, _session = make_tools()

  def boom(*args, **kwargs):
    raise RuntimeError("token=secret123 in /home/secret/x.sock")

  try:
    tools.gef_run = boom
    env = tools.dispatch("gef_run", "heap chunks")
    assert env["data"]["error"]["code"] == "internal-error"
    message = env["data"]["error"]["message"]
    assert "/home/secret" not in message
    assert "secret123" not in message
    assert "RuntimeError" in message
    assert env["hints"]
  finally:
    agent.stop()


def test_dispatch_guard_never_leaks_exceptions_through_the_mcp_layer():
  import asyncio
  import json

  from gef_mcp.server.app import build_server

  tools, agent, _session = make_tools()

  def boom(*args, **kwargs):
    raise RuntimeError("kaboom path=/tmp/secret.sock")

  try:
    tools.gef_run = boom
    server = build_server(tools)
    result = asyncio.run(server.call_tool("gef_run", {"command": "heap chunks"}))
    payload = json.loads(result.content[0].text)
    assert payload["data"]["error"]["code"] == "internal-error"
    assert "/tmp/secret.sock" not in payload["data"]["error"]["message"]
  finally:
    agent.stop()


def test_session_state_reports_the_running_server_version():
  tools, agent, _session = make_tools()
  try:
    env = tools.session_state()
    assert env["session"]["server_version"] == importlib.metadata.version("gef-mcp")
  finally:
    agent.stop()


def test_session_state_omits_gef_commit_without_a_managed_home():
  tools, agent, _session = make_tools()
  try:
    env = tools.session_state()
    assert "gef_commit" not in env["data"]
  finally:
    agent.stop()


def test_session_state_reports_the_managed_gef_commit(tmp_path):
  provision.write_lock(tmp_path, {"commit": "abc1234", "python": "3.14.4"})

  agent = FakeAgent(
    entries=ENTRIES,
    state={
      "gdb_version": "17.1",
      "mode": "userspace",
      "arch": "x86_64",
      "running": True,
      "kernel": False,
    },
  )
  agent.start()
  mgr = SessionManager(home=tmp_path, agent_path=None)
  mgr.attach_remote(agent.path, agent.token)
  tools = Tools(mgr)
  try:
    env = tools.session_state()
    assert env["session"]["gef_commit"] == "abc1234"
    assert env["session"]["server_version"]
  finally:
    agent.stop()


def test_search_results_are_slimmed_to_discovery_fields():
  tools, agent, _session = make_tools(entries=ENTRIES)
  env = tools.search_commands("heap", limit=5)
  slim = {"name", "aliases", "category", "summary", "policy_class"}
  assert env["data"]["results"], "expected at least one available result"
  for r in env["data"]["results"]:
    assert set(r) <= slim
  for u in env["data"]["unavailable"]:
    assert set(u) <= slim | {"unavailable_reason", "next_state_change"}
    assert "unavailable_reason" in u
  agent.stop()
def test_command_detail_slims_default_preconditions():
  tools, agent, _session = make_tools(entries=ENTRIES)
  detail = tools.command_detail("heap chunks")
  pre = detail["data"]["preconditions"]
  assert pre == {"requires_running": True}
  agent.stop()
def test_command_detail_doc_drops_duplicated_sections_and_ansi():
  entries = [
    {
      "name": "fancy",
      "aliases": [],
      "category": "cat",
      "summary": "Do a thing.",
      "doc": "Do a thing.\n\n\x1b[1;33mSyntax:\x1b[0m\nusage: fancy\n\n\x1b[1;33mExample:\x1b[0m\n  fancy\n",
      "example": "  fancy\n",
      "note": "",
      "syntax": "usage: fancy\n",
      "schema": {},
      "preconditions": {},
    }
  ]
  tools, agent, _session = make_tools(entries=entries)
  detail = tools.command_detail("fancy")
  assert "\x1b" not in json.dumps(detail)
  assert "doc" not in detail["data"]
  assert detail["data"]["syntax"] == "usage: fancy\n"
  agent.stop()
def test_repeated_envelopes_suppress_unchanged_state_echo():
  tools, agent, session = make_tools(entries=ENTRIES)
  first = tools.search_commands("heap", limit=5)
  assert first["session"].get("mode") is not None
  second = tools.search_commands("patch", limit=5)
  assert second["session"] == {"id": session.id, "state_unchanged": True}
  agent.state["mode"] = "kernel"
  third = tools.search_commands("heap", limit=5)
  assert third["session"]["mode"] == "kernel"
  agent.stop()
