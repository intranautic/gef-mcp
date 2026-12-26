import importlib.metadata
import json
import os
import select
import subprocess
import sys
import threading
import time
from pathlib import Path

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
  responses=None,
  capabilities=frozenset({"read"}),
  state=None,
  entries=None,
  artifacts_root=None,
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
  return Tools(mgr, artifacts_root=artifacts_root), agent, session


def make_entry(name, **extra):
  base = {
    "name": name,
    "aliases": [],
    "category": "03-d. Memory - Patch",
    "summary": f"{name} summary.",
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
  }
  base.update(extra)
  return base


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


def test_gdb_run_refuses_smuggled_second_line():
  # 'info program' alone is read-only, but a second line smuggled after a
  # newline must never execute unclassified: the whole call is judged by
  # the worst line, and `shell` needs the host capability it does not have.
  tools, agent, session = make_tools()
  env = tools.gdb_run("info program\nshell echo x > /tmp/smuggled")
  assert env["data"].get("ok") is not True
  assert env["data"]["error"]["code"] == "host"
  agent.stop()


def test_gdb_run_classifies_every_line_of_a_multiline_command():
  # every line recognised: the call is allowed, gated by the worst class
  tools, agent, session = make_tools(
    capabilities=frozenset({"read", "process-control"})
  )
  env = tools.gdb_run("info program\ninfo registers")
  assert env["data"]["ok"] is True
  agent.stop()


def test_gef_run_refuses_smuggled_second_line():
  tools, agent, session = make_tools()
  env = tools.gef_run("heap chunks\nshell echo x > /tmp/smuggled")
  assert env["data"].get("ok") is not True
  assert env["data"]["error"]["code"] == "host"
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
    assert env["data"]["cancelled"] is True
    assert agent.cancel_calls >= 1
  finally:
    agent.stop()


def test_gdb_run_honours_a_timeout_parameter():
  from gef_mcp.server.sessions import SessionManager

  agent = FakeAgent(
    entries=ENTRIES, state={"gdb_version": "17.1"}, hang_methods=("command",)
  )
  agent.start()
  mgr = SessionManager(agent_path=None)
  mgr.attach_remote(agent.path, agent.token)
  tools = Tools(mgr, default_timeout=30.0, timeout_grace=0.3)
  try:
    env = tools.gdb_run("x/1i $pc", timeout=0.2)
    assert env["data"]["error"]["code"] == "timeout"
    assert env["data"]["cancelled"] is True
    sent = [p for m, p in agent.requests if m == "command"]
    assert sent and sent[-1]["timeout"] == 0.2
  finally:
    agent.stop()


def test_cancelled_command_is_marked_and_never_reads_as_success():
  # an agent-side cancel (KeyboardInterrupt inside gdb.execute) must never
  # look like a successful empty command
  tools, agent, session = make_tools(
    responses={
      "command": {"ok": False, "output": "", "error": None, "cancelled": True}
    }
  )
  env = tools.gef_run("heap chunks")
  assert env["data"]["ok"] is False
  assert env["data"]["status"] == "cancelled"
  assert env["data"]["cancelled"] is True
  agent.stop()


def test_session_list_marks_the_current_session():
  agent_a = FakeAgent(entries=ENTRIES, state={"gdb_version": "17.1"})
  agent_b = FakeAgent(entries=ENTRIES, state={"gdb_version": "17.1"})
  agent_a.start()
  agent_b.start()
  tools = Tools(SessionManager(agent_path=None))
  try:
    assert tools.session_list()["data"]["current"] is None
    first = tools.session_attach(agent_a.path, agent_a.token)["data"]["session"]
    second = tools.session_attach(agent_b.path, agent_b.token)["data"]["session"]
    listed = tools.session_list()["data"]
    assert listed["current"] == second
    assert {s["id"] for s in listed["sessions"]} == {first, second}
    tools.session_close(second)
    assert tools.session_list()["data"]["current"] == first
  finally:
    agent_a.stop()
    agent_b.stop()


def test_unknown_explicit_session_id_gets_a_specific_error():
  tools, agent, session = make_tools()
  env = tools.gef_run("x/1i $pc", session="bogus-id")
  assert env["data"]["error"]["code"] == "no-session"
  assert "bogus-id" in env["data"]["error"]["message"]
  assert "gef_session_list" in env["data"]["error"]["message"]
  agent.stop()


def test_session_open_exit_126_hints_at_executability():
  class NotExecutableManager:
    def create_owned(self, program=None, args=None):
      raise SessionError("During startup program exited with code 126.")

  env = Tools(NotExecutableManager()).session_open(program="/bin/true")
  assert env["data"]["error"]["code"] == "session-start-failed"
  joined = " ".join(env["hints"]) + env["data"]["error"]["message"]
  assert "executable" in joined or "interpreter" in joined


def test_interrupt_cancels_the_agent():
  tools, agent, session = make_tools()
  try:
    env = tools.interrupt()
    assert env["data"]["cancelled"] is True
    assert agent.cancel_calls == 1
    # the inferior itself is also asked to stop (best effort)
    halt = [params for method, params in agent.requests
            if method == "command" and params.get("command") == "interrupt"]
    assert halt, "interrupt should also request an inferior halt"
    assert env["data"]["halt_requested"] is True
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


def test_command_detail_carries_module_note_only_for_matching_entries():
  angr = make_entry("angr", summary="Use angr to find simple constraints.")
  checksec = make_entry("checksec", summary="Check binary protections.")
  tools, agent, _session = make_tools(entries=[angr, checksec])
  detail = tools.command_detail("angr")["data"]
  assert "angr" in detail["preconditions"]["module_note"]
  plain = tools.command_detail("checksec")["data"]
  assert "module_note" not in plain["preconditions"]
  assert "module_note" not in plain
  agent.stop()


def test_instructions_name_the_kernel_symbol_setup_commands():
  # fresh kernel sessions need the symbol loaders first; KASLR/raw-dump
  # targets otherwise hide every kernel command behind NO_SYMBOL
  from gef_mcp.server.app import INSTRUCTIONS

  assert "vmlinux-to-elf-apply" in INSTRUCTIONS
  assert "ksymaddr-remote-apply" in INSTRUCTIONS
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


_FS_WRITE_ENTRIES = [make_entry("heap chunks"), make_entry("saveo")]


def test_fs_write_slash_free_argument_is_confined_to_the_artifacts_root(tmp_path):
  # a bare filename used to skip confinement entirely, so GEF resolved it
  # against the gdb process CWD - outside the artifacts root; it must be
  # treated as artifacts-root-relative and dispatched as an absolute path
  # under the root
  tools, agent, _session = make_tools(
    entries=_FS_WRITE_ENTRIES,
    capabilities=frozenset({"read", "fs-write"}),
    artifacts_root=tmp_path,
  )
  try:
    env = tools.gef_run("saveo -o escape7.md", allow_mutation=True)
    assert env["data"]["ok"] is True
    sent = [p for m, p in agent.requests if m == "command"]
    assert sent, "the fs-write command should have been dispatched"
    dispatched = sent[-1]["command"]
    assert dispatched != "saveo -o escape7.md", "bare token must be rewritten"
    written = dispatched.split("-o ", 1)[1]
    assert Path(written).resolve() == (tmp_path / "escape7.md").resolve()
    assert written.startswith(str(tmp_path)), "write must land under the root"

    # a relative path with a slash is joined onto the root as well: GEF
    # would otherwise resolve it against the CWD too
    env = tools.gef_run("saveo -o sub/out.bin", allow_mutation=True)
    assert env["data"]["ok"] is True
    sent = [p for m, p in agent.requests if m == "command"]
    written = sent[-1]["command"].split("-o ", 1)[1]
    assert Path(written).resolve() == (tmp_path / "sub" / "out.bin").resolve()
  finally:
    agent.stop()


def test_fs_write_quoted_absolute_path_is_denied(tmp_path):
  # '"/abs/x"' used to pass confinement because Path() saw a quoted RELATIVE
  # path under the root; GEF strips the quotes and writes at the absolute
  # path. The quotes must be stripped before the path is checked.
  tools, agent, _session = make_tools(
    entries=_FS_WRITE_ENTRIES,
    capabilities=frozenset({"read", "fs-write"}),
    artifacts_root=tmp_path,
  )
  try:
    env = tools.gef_run('saveo -o "/tmp/escape-quoted.bin"', allow_mutation=True)
    assert env["data"]["error"]["code"] == "path"
    assert not [p for m, p in agent.requests if m == "command"], (
      "a denied fs-write must never be dispatched"
    )
  finally:
    agent.stop()


def test_fs_write_quoted_relative_shapes_are_denied_or_confined(tmp_path):
  # quote stripping must also defuse quoted traversal and quoted tilde
  # shapes, which GEF resolves after removing the quotes
  tools, agent, _session = make_tools(
    entries=_FS_WRITE_ENTRIES,
    capabilities=frozenset({"read", "fs-write"}),
    artifacts_root=tmp_path,
  )
  try:
    for arg in ('"../../escape-quoted.bin"', '"~/escape-quoted.bin"'):
      env = tools.gef_run(f"saveo -o {arg}", allow_mutation=True)
      assert env["data"]["error"]["code"] == "path", arg
    assert not [p for m, p in agent.requests if m == "command"]
  finally:
    agent.stop()


def test_fs_write_previously_blocked_shapes_stay_denied(tmp_path):
  tools, agent, _session = make_tools(
    entries=_FS_WRITE_ENTRIES,
    capabilities=frozenset({"read", "fs-write"}),
    artifacts_root=tmp_path,
  )
  try:
    for arg in ("/etc/passwd", "../../escape.bin", "~/escape.bin"):
      env = tools.gef_run(f"saveo -o {arg}", allow_mutation=True)
      assert env["data"]["error"]["code"] == "path", arg
    assert not [p for m, p in agent.requests if m == "command"]
  finally:
    agent.stop()


def test_fs_write_inside_root_absolute_path_still_succeeds(tmp_path):
  tools, agent, _session = make_tools(
    entries=_FS_WRITE_ENTRIES,
    capabilities=frozenset({"read", "fs-write"}),
    artifacts_root=tmp_path,
  )
  try:
    env = tools.gef_run(
      f"saveo -o {tmp_path / 'out.bin'}", allow_mutation=True
    )
    assert env["data"]["ok"] is True
  finally:
    agent.stop()


def test_empty_query_returns_a_structured_empty_result():
  # '' used to raise KeyError('unavailable_total') (internal-error via the
  # MCP funnel); an empty query is a plausible model call and must answer
  # with an empty, well-shaped result instead
  tools, agent, _session = make_tools(entries=ENTRIES)
  for query in ("", "   "):
    env = tools.search_commands(query)
    assert "error" not in env["data"], query
    assert env["data"]["results"] == []
    assert env["data"]["unavailable"] == []
    assert env["data"]["unavailable_total"] == 0
    assert env["data"]["total"] == 0
    # the MCP handler funnels through tools.dispatch
    dispatched = tools.dispatch("search_commands", query)
    assert "error" not in dispatched["data"], query
    assert dispatched["data"]["results"] == []
  agent.stop()


def test_non_positive_timeout_is_denied_without_dispatch():
  # timeout=-5 used to reach the client socket as settimeout(-5) and surface
  # as a misleading 'connection' error; it must be denied with the valid
  # range before anything is sent
  tools, agent, _session = make_tools(entries=ENTRIES)
  for bad in (-5, 0):
    for call in (
      lambda t=bad: tools.gef_run("heap chunks", timeout=t),
      lambda t=bad: tools.gdb_run("x/1i $pc", timeout=t),
    ):
      env = call()
      error = env["data"]["error"]
      assert error["code"] == "invalid-argument"
      assert "timeout" in error["message"]
      assert "3600" in error["message"], "the message must name the range"
  assert not [p for m, p in agent.requests if m == "command"]
  agent.stop()


def test_huge_timeout_is_clamped_to_the_cap():
  # timeout=999999 used to schedule the cancellation timer days out
  tools, agent, _session = make_tools(entries=ENTRIES)
  try:
    env = tools.gef_run("heap chunks", timeout=999_999)
    assert env["data"]["ok"] is True
    env = tools.gdb_run("x/1i $pc", timeout=999_999)
    assert env["data"]["ok"] is True
    sent = [p for m, p in agent.requests if m == "command"]
    assert [p["timeout"] for p in sent] == [3600.0, 3600.0]
    assert all(p["timeout"] <= 3600.0 for p in sent)
  finally:
    agent.stop()


def test_timeout_inside_the_range_is_sent_unchanged():
  tools, agent, _session = make_tools(entries=ENTRIES)
  try:
    tools.gef_run("heap chunks", timeout=30)
    tools.gdb_run("x/1i $pc", timeout=1.5)
    sent = [p for m, p in agent.requests if m == "command"]
    assert [p["timeout"] for p in sent] == [30.0, 1.5]
  finally:
    agent.stop()


def test_unknown_long_session_id_is_truncated_in_the_error():
  # the echoed id is unvalidated input; a 5000-char id used to produce a
  # 5159-char message on every tool call
  tools = Tools(SessionManager(agent_path=None))
  env = tools.gef_run("heap chunks", session="A" * 5000)
  assert env["data"]["error"]["code"] == "no-session"
  message = env["data"]["error"]["message"]
  assert len(message) < 400
  assert "A" * 41 not in message
  assert "...[truncated]" in message
  # short ids still echo in full
  env = tools.gef_run("heap chunks", session="bogus-id")
  assert "bogus-id" in env["data"]["error"]["message"]


def test_http_announce_reaches_piped_stdout_before_exit():
  # under nohup the announce prints go to a non-tty pipe; without flush=True
  # the generated token stays in the buffer until process exit, so an
  # operator tailing the log never sees it while the server runs. Spawn the
  # real server with piped stdout and read its announce while it lives.
  script = (
    "import threading, time;"
    "from gef_mcp.server.http_server import serve_http;"
    "threading.Thread("
    "target=serve_http, kwargs={'port': 0}, daemon=True"
    ").start();"
    "time.sleep(120)"
  )
  proc = subprocess.Popen(
    [sys.executable, "-c", script],
    stdout=subprocess.PIPE,
    stderr=subprocess.DEVNULL,
  )
  try:
    fd = proc.stdout.fileno()
    deadline = time.monotonic() + 30
    data = ""
    while time.monotonic() < deadline:
      ready = select.select([fd], [], [], 5)[0]
      if not ready:
        continue
      chunk = os.read(fd, 8192)
      if not chunk:
        break
      data += chunk.decode(errors="replace")
      if "serving http://" in data and "generated access token" in data:
        break
    assert "serving http://" in data, f"announce never flushed: {data!r}"
    assert "generated access token" in data, "token print never flushed"
  finally:
    proc.kill()
    proc.wait(timeout=15)
