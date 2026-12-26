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


def test_bare_dash_o_offset_flag_is_not_fs_write():
  # GEF usage strings use -o for offsets too; only an output-ish metavar
  # after the flag means a file is written.
  assert policy.classify_gef_command("heap chunks", syntax="[-o PEEK_OFFSET]") == (
    policy.READ
  )
  assert policy.classify_gef_command("dumpargs", syntax="[-c COUNT] [-o]") == (
    policy.READ
  )
  # an output metavar or --output still means fs-write
  assert policy.classify_gef_command("x", syntax="-o FILE") == policy.FS_WRITE
  assert policy.classify_gef_command("x", syntax="-o PATH") == policy.FS_WRITE
  assert policy.classify_gef_command("x", syntax="--output=FILE") == policy.FS_WRITE
  assert policy.classify_gef_command("x", syntax="--output FILE") == policy.FS_WRITE


def test_gdb_verbs_allowlist_and_denial():
  assert policy.classify_gdb_command("x/16i $pc") == policy.READ
  assert policy.classify_gdb_command("info registers") == policy.READ
  assert policy.classify_gdb_command("python print(1)") == policy.HOST
  assert policy.classify_gdb_command("shell ls") == policy.HOST
  assert policy.classify_gdb_command("call foo()") == policy.MUTATE
  assert policy.classify_gdb_command("frobnicate") is None


def test_interrupt_and_stop_are_process_control_verbs():
  assert policy.classify_gdb_command("interrupt") == policy.PROCESS
  assert policy.classify_gdb_command("stop") == policy.PROCESS
  # consistent with run/continue: gated on allow_mutation and capability
  with pytest.raises(policy.PolicyError):
    policy.check(policy.PROCESS, granted=frozenset({"read"}), allow_mutation=False)
  policy.check(
    policy.PROCESS, granted=frozenset({"read", "process-control"}), allow_mutation=True
  )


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


def test_dump_name_markers_match_the_name_not_the_prose():
  # usage prose mentioning dump/save must not fs-write-classify a reader
  assert policy.classify_gef_command("kcred", syntax="virtual address to dump") == (
    policy.READ
  )
  # a dump/save in the command name itself still writes
  assert policy.classify_gef_command("kdiff save") == policy.FS_WRITE


def test_curated_read_overrides_for_print_only_dump_commands():
  # verified against the managed GEF source: these print to output only
  for name in ["newlib-heap-dump", "tcmalloc-heap-dump", "dtor-dump", "onegadget"]:
    assert policy.classify_gef_command(name) == policy.READ, name
  # genuinely file-writing commands stay fs-write
  for name in [
    "dump-image",
    "heap dump-image",
    "saveo",
    "proc-dump",
    "highmem-dump",
    "vmlinux-to-elf-apply",
    "heap tracer",
    "smart-memory-dump",
    "gef dump-commands",
    "gef save",
  ]:
    assert policy.classify_gef_command(name) == policy.FS_WRITE, name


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


def test_heap_try_family_is_mutate_not_read():
  """heap try-malloc/free/realloc/calloc call libc in the target - they
  mutate the heap, so they must not pass as read-only commands."""
  from gef_mcp.server import policy
  for name in (
    "heap try-malloc",
    "heap try-free",
    "heap try-realloc",
    "heap try-calloc",
  ):
    assert policy.classify_gef_command(name) == policy.MUTATE, name
  # the read-only heap inspectors stay read
  for name in ("heap chunks", "heap bins tcache", "heap arena"):
    assert policy.classify_gef_command(name) == policy.READ, name
