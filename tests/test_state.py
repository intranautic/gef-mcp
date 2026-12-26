from gef_mcp.agent.state import snapshot


class FakeInferior:
  pid = 4321
  num = 1

  def threads(self):
    return [object(), object()]


class FakeGdb:
  VERSION = "17.1"

  class events:
    pass

  def selected_inferior(self):
    return FakeInferior()

  def selected_thread(self):
    return object()

  def breakpoints(self):
    return []

  def inferiors(self):
    return [FakeInferior()]


class FakeGef:
  GEF_FILEPATH = "/managed/gef/gef.py"
  GEF_RC = "/managed/rc/s1.gef.rc"
  GEF_TEMP_DIR = "/managed/tmp/s1/gef"

  def is_qemu_system(self):
    return False

  def is_kgdb(self):
    return False

  def is_remote_debug(self):
    return True

  def is_wine(self):
    return False

  def is_vmware(self):
    return False

  def get_arch(self):
    return "x86_64"


def test_snapshot_reports_mode_arch_and_target():
  s = snapshot(FakeGdb(), FakeGef())
  assert s["gdb_version"] == "17.1"
  assert s["gef_path"] == "/managed/gef/gef.py"
  assert s["gef_rc"] == "/managed/rc/s1.gef.rc"
  assert s["gef_temp_dir"] == "/managed/tmp/s1/gef"
  assert s["mode"] == "qemu-user"
  assert s["arch"] == "x86_64"
  assert s["pid"] == 4321 and s["threads"] == 2 and s["inferiors"] == 1
  assert s["breakpoints"] == []


def test_snapshot_reports_kernel_and_target_presence():
  s = snapshot(FakeGdb(), FakeGef())
  assert s["kernel"] is False  # FakeGef has no is_in_kernel
  assert s["target_present"] is True  # an inferior exists
  assert s["executing"] is False  # nothing has resumed it


def test_snapshot_reports_kernel_when_gef_says_so():
  class KernelGef(FakeGef):
    def is_in_kernel(self):
      return True

  assert snapshot(FakeGdb(), KernelGef())["kernel"] is True


def test_snapshot_survives_missing_gef_helpers():
  s = snapshot(FakeGdb(), object())
  assert s["mode"] == "unknown"
  assert s["arch"] is None
  assert s["gef_path"] is None


class BareGdb(FakeGdb):
  """Nothing loaded, nothing run: gdb at its empty prompt."""

  def selected_inferior(self):
    raise RuntimeError("no inferior")

  def inferiors(self):
    return []


class LoadedGdb(FakeGdb):
  """A file is loaded but no inferior was ever run."""

  def selected_inferior(self):
    raise RuntimeError("no inferior")

  def inferiors(self):
    return []

  def objfiles(self):
    return [object(), object()]


class PlainGef(FakeGef):
  def is_remote_debug(self):
    return False


def test_snapshot_distinguishes_loaded_executable_from_running_target():
  bare = snapshot(BareGdb(), PlainGef())
  assert bare["executable_loaded"] is False
  assert bare["target_present"] is False


class RunningThread:
  def is_running(self):
    return True


class StoppedThread:
  def is_running(self):
    return False


class SilentThread:
  """A gdb without thread state reporting."""


class RunningInferior:
  pid = 4321
  num = 1

  def __init__(self, threads):
    self._threads = threads

  def threads(self):
    return self._threads


class FreeRunningGdb(FakeGdb):
  """Target present and a thread actually executing."""

  def __init__(self, threads):
    self._threads = threads

  def selected_inferior(self):
    return RunningInferior(self._threads)


def test_snapshot_reports_inferior_running_separately_from_target_present():
  # a free-running inferior must be visible even though the agent is idle
  free = snapshot(FreeRunningGdb([RunningThread(), StoppedThread()]), PlainGef())
  assert free["inferior_running"] is True
  assert free["target_present"] is True
  assert free["executing"] is False  # agent-side busy flag, unchanged

  stopped = snapshot(FreeRunningGdb([StoppedThread(), StoppedThread()]), PlainGef())
  assert stopped["inferior_running"] is False
  assert stopped["target_present"] is True

  # threads that expose no state (or no inferior at all) are not running
  assert snapshot(FreeRunningGdb([SilentThread()]), PlainGef())["inferior_running"] is False
  assert snapshot(BareGdb(), PlainGef())["inferior_running"] is False

  bare = snapshot(BareGdb(), PlainGef())
  assert bare["running"] is False

  loaded = snapshot(LoadedGdb(), PlainGef())
  assert loaded["executable_loaded"] is True
  assert loaded["target_present"] is False
  assert loaded["running"] is False


def test_snapshot_executable_loaded_for_a_running_target():
  s = snapshot(FakeGdb(), FakeGef())
  assert s["executable_loaded"] is True
  assert s["target_present"] is True
