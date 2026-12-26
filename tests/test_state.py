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


def test_snapshot_survives_missing_gef_helpers():
    s = snapshot(FakeGdb(), object())
    assert s["mode"] == "unknown"
    assert s["arch"] is None
    assert s["gef_path"] is None
