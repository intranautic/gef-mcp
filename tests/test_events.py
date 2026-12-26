from gef_mcp.agent.events import EventQueue, install


def test_queue_is_bounded_and_drains_in_order():
    q = EventQueue(maxlen=2)
    q.push("stop", {"reason": "SIGINT"})
    q.push("resume", {})
    q.push("exit", {"code": 0})
    assert len(q) == 2
    assert q.drain() == [{"kind": "resume", "data": {}}, {"kind": "exit", "data": {"code": 0}}]
    assert q.drain() == []


class FakeEvents:
    def __init__(self):
        self.connected = {}

    def __getattr__(self, name):
        def connect(fn):
            self.connected[name] = fn
        return connect


class FakeGdb:
    def __init__(self):
        self.events = FakeEvents()


class StopEvent:
    stop_signal = "SIGINT"


def test_install_connects_hooks_and_pushes_json_safe_payloads():
    gdb_mod = FakeGdb()
    q = EventQueue()
    install(gdb_mod, q)
    assert {"stop", "cont", "exited", "new_objfile", "breakpoint_created"} <= set(gdb_mod.events.connected)
    gdb_mod.events.connected["stop"](StopEvent())
    assert q.drain() == [{"kind": "stop", "data": {"reason": "SIGINT"}}]


def test_queue_tracks_whether_the_target_is_executing():
    gdb_mod = FakeGdb()
    q = EventQueue()
    install(gdb_mod, q)
    assert q.executing is False
    gdb_mod.events.connected["cont"](object())
    assert q.executing is True
    gdb_mod.events.connected["stop"](StopEvent())
    assert q.executing is False


def test_install_tolerates_missing_hooks():
    class Bare:
        pass

    install(Bare(), EventQueue())
