import pytest

from gef_mcp.server import policy


def test_write_markers_are_classified_as_mutation():
  for name in [
    "patch",
    "memory write",
    "set-register",
    "mprotect",
    "call-syscall",
    "hijack-fd",
  ]:
    assert policy.classify_gef_command(name) == policy.MUTATE, name


def test_process_host_and_fs_classes():
  assert policy.classify_gef_command("attach") == policy.PROCESS
  assert policy.classify_gef_command("kill-threads") == policy.PROCESS
  assert policy.classify_gef_command("v8", syntax="--load-v8-gdbinit") == policy.HOST
  assert policy.classify_gef_command("tmux-setup") == policy.HOST
  assert policy.classify_gef_command("dump-image", syntax="-o FILE") == policy.FS_WRITE


def test_plain_read_commands_stay_read():
  for name in [
    "heap chunks",
    "checksec",
    "vmmap",
    "registers",
    "xinfo",
    "kwalk rbtree",
  ]:
    assert policy.classify_gef_command(name) == policy.READ, name


def test_gdb_verbs_allowlist_and_denial():
  assert policy.classify_gdb_command("x/16i $pc") == policy.READ
  assert policy.classify_gdb_command("info registers") == policy.READ
  assert policy.classify_gdb_command("python print(1)") == policy.HOST
  assert policy.classify_gdb_command("shell ls") == policy.HOST
  assert policy.classify_gdb_command("call foo()") == policy.MUTATE
  assert policy.classify_gdb_command("frobnicate") is None


def test_gef_prefixed_commands_are_classified_conservatively():
  assert policy.classify_gdb_command("gef status") == policy.READ
  assert policy.classify_gdb_command("gef config gef.disable_color True") == policy.HOST
  assert policy.classify_gdb_command("gef frobnicate") is None


def test_breakpoint_and_session_state_verbs_are_read():
  """Debugger session state is not mutation: breakpoints and frame selection are read."""
  for command in [
    "break main",
    "tbreak *0x1000",
    "rbreak foo",
    "delete 1",
    "clear",
    "enable 1",
    "disable 1",
    "condition 1 x==1",
    "watch x",
    "frame 2",
    "up",
    "down",
    "thread 1",
  ]:
    assert policy.classify_gdb_command(command) == policy.READ, command


def test_check_gates_by_capability_and_opt_in():
  policy.check(policy.READ, granted=frozenset({"read"}), allow_mutation=False)
  with pytest.raises(policy.PolicyError):
    policy.check(policy.MUTATE, granted=frozenset({"read"}), allow_mutation=True)
  policy.check(
    policy.MUTATE, granted=frozenset({"read", "mutate-target"}), allow_mutation=True
  )
  with pytest.raises(policy.PolicyError):
    policy.check(
      policy.MUTATE, granted=frozenset({"read", "mutate-target"}), allow_mutation=False
    )
  with pytest.raises(policy.PolicyError):
    policy.check(
      policy.HOST, granted=frozenset({"read", "mutate-target"}), allow_mutation=True
    )
  policy.check(policy.HOST, granted=frozenset({"read", "host"}), allow_mutation=True)


def test_audit_log_records_entries():
  log = policy.AuditLog()
  log.record("s1", "gef_run", {"command": "patch"}, "denied")
  assert log.entries() == [
    {
      "session": "s1",
      "tool": "gef_run",
      "arguments": {"command": "patch"},
      "outcome": "denied",
    }
  ]
