import pytest

from gef_mcp.server import policy
from gef_mcp.server.catalog import Catalog


def entry(name, **extra):
    base = {"name": name, "aliases": [], "category": "03-d. Memory - Patch",
            "summary": f"{name} summary.", "doc": "", "example": "", "note": "", "syntax": "",
            "schema": {"type": "object", "properties": {}},
            "preconditions": {"requires_running": True, "requires_kernel": False,
                              "requires_arch_set": False, "required_modes": [],
                              "excluded_modes": [], "required_archs": [], "excluded_archs": [],
                              "modules": [], "timeout": None}}
    base.update(extra)
    return base


ENTRIES = [entry("heap chunks", aliases=["chunks"]),
           entry("stub"), entry("load-file"), entry("kmod-load"), entry("saveo")]


def make_tools(responses=None, capabilities=frozenset({"read"}), **kwargs):
    from gef_mcp.server.sessions import SessionManager
    from gef_mcp.server.tools.meta import Tools
    from tests.fake_agent import FakeAgent

    agent = FakeAgent(responses=responses or {}, entries=ENTRIES,
                      state={"gdb_version": "17.1", "mode": "userspace", "arch": "x86_64",
                             "running": True, "kernel": False})
    agent.start()
    mgr = SessionManager(agent_path=None, capabilities=capabilities)
    # an explicit grant, because a remote session defaults to read-only
    mgr.attach_remote(agent.path, agent.token, capabilities=capabilities)
    return Tools(mgr, **kwargs), agent


def test_curated_overrides_pin_known_dangerous_commands():
    expected = {
        "stub": policy.MUTATE,
        "load-file": policy.MUTATE,
        "kmod-load": policy.HOST,
        "ropper": policy.HOST,
        "saveo": policy.FS_WRITE,
        "vmlinux-to-elf-apply": policy.FS_WRITE,
    }
    for name, classification in expected.items():
        assert policy.classify_gef_command(name) == classification, name
        assert policy.classify_gef_command(f"{name} -o /tmp/x") == classification, name


def test_catalog_entry_exposes_the_policy_verdict():
    cat = Catalog.from_entries([entry("patch"), entry("heap chunks", aliases=["chunks"])])
    assert cat.get("patch").policy_class == policy.MUTATE
    assert cat.get("chunks").policy_class == policy.READ


def test_target_and_attach_are_process_control():
    assert policy.classify_gdb_command("target remote :1234") == policy.PROCESS
    assert policy.classify_gdb_command("attach 1234") == policy.PROCESS


def test_abbreviations_resolve_to_their_verb():
    assert policy.classify_gdb_command("c") == policy.PROCESS
    assert policy.classify_gdb_command("b main") == policy.READ
    assert policy.classify_gdb_command("att 1234") == policy.PROCESS
    assert policy.classify_gdb_command("disas $pc") == policy.READ
    assert policy.classify_gdb_command("n") == policy.PROCESS


def test_print_with_a_call_is_mutation():
    assert policy.classify_gdb_command("print foo()") == policy.MUTATE
    assert policy.classify_gdb_command("p $rax") == policy.READ
    assert policy.classify_gdb_command("print 1+1") == policy.READ


def test_gef_run_denies_arbitrary_python_source_and_monitor():
    tools, agent = make_tools()
    try:
        for command in ["python import os; os.system('id')", "source /tmp/evil.gdb",
                        "monitor info registers", "quit",
                        "gef config gef.disable_color False", "target remote :1234"]:
            env = tools.gef_run(command)
            error = env["data"].get("error")
            assert error, command
            assert error["code"] in {"denied", "host", "process-control"}, command
    finally:
        agent.stop()


def test_gef_run_gates_curated_mutations():
    tools, agent = make_tools()
    try:
        assert tools.gef_run("stub")["data"]["error"]["code"] == "mutate-target"
        assert tools.gef_run("load-file")["data"]["error"]["code"] == "mutate-target"
        assert tools.gef_run("kmod-load")["data"]["error"]["code"] == "host"
    finally:
        agent.stop()


def test_gef_run_still_runs_a_known_gef_command():
    tools, agent = make_tools()
    try:
        assert tools.gef_run("heap chunks")["data"]["ok"] is True
    finally:
        agent.stop()


def test_remote_sessions_are_read_only_even_when_the_server_is_elevated():
    from gef_mcp.server.sessions import SessionManager
    from tests.fake_agent import FakeAgent

    agent = FakeAgent(entries=ENTRIES, state={"gdb_version": "17.1"})
    agent.start()
    mgr = SessionManager(agent_path=None,
                         capabilities=frozenset({"read", "mutate-target", "host"}))
    try:
        session = mgr.attach_remote(agent.path, agent.token)
        assert session.capabilities == frozenset({"read"})
    finally:
        agent.stop()


def test_fs_write_paths_outside_the_artifacts_root_are_denied(tmp_path):
    tools, agent = make_tools(capabilities=frozenset({"read", "fs-write"}),
                              artifacts_root=tmp_path)
    try:
        inside = tools.gef_run(f"saveo -o {tmp_path / 'out.bin'}", allow_mutation=True)
        error = inside["data"].get("error")
        assert error is None or error.get("code") != "path"

        outside = tools.gef_run("saveo -o /etc/passwd", allow_mutation=True)
        assert outside["data"]["error"]["code"] == "path"
    finally:
        agent.stop()


def test_audit_records_denials_and_successes():
    from gef_mcp.server import policy as policy_module

    audit = policy_module.AuditLog()
    tools, agent = make_tools(capabilities=frozenset({"read", "mutate-target"}), audit=audit)
    try:
        tools.gef_run("stub")
        tools.gef_run("stub", allow_mutation=True)
        assert [e["outcome"] for e in audit.entries()] == ["denied", "allowed"]
    finally:
        agent.stop()


def test_capabilities_come_from_the_environment(monkeypatch):
    from gef_mcp.server.app import capabilities_from_env

    monkeypatch.delenv("GEF_MCP_CAPABILITIES", raising=False)
    assert capabilities_from_env() == frozenset({"read"})

    monkeypatch.setenv("GEF_MCP_CAPABILITIES", "read, mutate-target ,host")
    assert capabilities_from_env() == frozenset({"read", "mutate-target", "host"})
