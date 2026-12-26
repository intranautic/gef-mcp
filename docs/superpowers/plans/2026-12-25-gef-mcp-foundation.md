# gef-mcp Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a working gef-mcp that can own or attach to a GDB+GEF session, search the live 507-command catalog with state filtering, and run any GEF command safely with capped output — read-only by default.

**Architecture:** A stdlib-only Python agent loaded inside GDB (`source`, no `gef.py` change) serves a length-prefixed JSON protocol on an authenticated UNIX socket, marshalling every GDB/GEF call onto GDB's main thread via `gdb.post_event`. A separate MCP server process in WSL owns sessions (spawning GDB against a managed, pinned GEF clone, or attaching to a human's agent), builds the catalog from the agent's live introspection, applies policy, and shapes output.

**Tech Stack:** Python 3.14 (agent: stdlib only; server: `mcp` SDK + stdlib), `uv` for packaging, `pytest` for tests, GDB 17.1 + `bata24/gef`.

**Spec:** `docs/superpowers/specs/2026-12-25-gef-mcp-design.md` — this plan implements its foundation slice; the discoverability depth, curated core, playbooks and kernel profile follow in later plans.

## Global Constraints

- Agent code imports **only the Python standard library**, plus `gdb` and `gef` at runtime. No third-party imports on the agent side.
- **GEF is never modified.** No edits to `gef.py`, no new `gef …` subcommand; the agent registers plain `gdb.Command` entries only.
- Owned sessions launch GDB with `-nx` and a generated init, and set `GEF_RC`, `TMPDIR`, `NO_COLOR` on the child. They never read or write `~/.gdbinit`, `~/.gef.rc`, `~/.gef/` or `/tmp/gef`.
- All GDB/GEF calls happen on GDB's main thread, dispatched with `gdb.post_event`. The socket thread never calls GDB APIs.
- Default capability is `read`; mutating calls need a per-call `allow_mutation=True`, and `process-control`/`host` need a session capability granted out-of-band. No tool raises a capability.
- Execution-control tools never block the MCP call: they return an operation handle; `wait_for_stop` blocks for a bounded time.
- Every tool response is capped and paginated, and carries an envelope with session state.
- Bridge socket is `0600` plus a token; refuse unauthenticated connections. No TCP.
- GEF's optional dependencies live in `<gef dir>/venv-gef`, and `Gef.fix_venv()` only loads them when the venv's Python minor version matches GDB's embedded Python — so the managed venv must be built with Python 3.14.
- The fork's `install-*.sh` scripts are never executed.
- Commit after every task; work on branch `feat/foundation`.

## Review Focus

These are the conditions the spec implies but that no happy-path test would catch. Each is pinned by a named test in the owning task.

1. **A command that never returns** (kernel/serial trace, hung attach) must not wedge the MCP call — `tests/test_bridge.py::test_command_timeout_cancels_and_reports`.
2. **A connection without a valid token** must be refused before any GDB work — `tests/test_bridge.py::test_unauthenticated_connection_is_refused`.
3. **A GEF revision that lacks an internal we expect** (remote session on a different fork build) must degrade, not crash — `tests/test_introspect.py::test_entry_survives_command_without_parser_or_decorators`.
4. **A mutating command smuggled through the generic runner** (`patch`, `memory write`, `call`) must be classified and gated — `tests/test_policy.py::test_write_markers_are_classified_as_mutation`.
5. **Oversized, ANSI-coloured output** must be stripped and capped with a truncation flag rather than dumped — `tests/test_output.py::test_cap_marks_truncation_and_strips_ansi`.
6. **A stale socket or lockfile from a dead server** must not block startup — `tests/test_provision.py::test_stale_lockfile_is_reported_not_fatal`.

---

### Task 1: Project scaffolding and wire protocol

**Files:**
- Create: `pyproject.toml`
- Create: `src/gef_mcp/__init__.py`
- Create: `src/gef_mcp/protocol.py`
- Create: `tests/conftest.py`
- Create: `tests/test_protocol.py`

**Interfaces:**
- Produces: `PROTOCOL_VERSION: int = 1`; `encode_frame(obj: dict) -> bytes`; `FrameReader` with `feed(data: bytes) -> list[dict]`; `hello_frame(agent_info: dict) -> dict`; `request_frame(id: str, method: str, params: dict) -> dict`; `response_frame(id: str, result: dict) -> dict`; `error_frame(id: str, code: str, message: str, detail: dict | None = None) -> dict`; `event_frame(kind: str, data: dict) -> dict`; `auth_frame(token: str) -> dict`. Frame shape: 4-byte big-endian unsigned length + UTF-8 JSON object.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_protocol.py
from gef_mcp.protocol import (FrameReader, encode_frame, hello_frame, request_frame,
                              response_frame, error_frame, event_frame, auth_frame,
                              PROTOCOL_VERSION)

def test_roundtrip_single_frame():
    frame = encode_frame(request_frame("r1", "command", {"command": "heap chunks"}))
    assert FrameReader().feed(frame) == [{"type": "request", "id": "r1",
                                          "method": "command",
                                          "params": {"command": "heap chunks"}}]

def test_partial_and_multiple_frames():
    a = encode_frame(event_frame("stop", {"reason": "SIGINT"}))
    b = encode_frame(response_frame("r2", {"output": "ok"}))
    reader = FrameReader()
    assert reader.feed(a[:5]) == []
    assert reader.feed(a[5:] + b) == [{"type": "event", "kind": "stop",
                                       "data": {"reason": "SIGINT"}},
                                      {"type": "response", "id": "r2", "ok": True,
                                       "result": {"output": "ok"}, "error": None}]

def test_hello_and_auth_carry_protocol_version():
    assert hello_frame({"gef_commit": "abc"})["protocol"] == PROTOCOL_VERSION
    assert auth_frame("t0ken") == {"type": "auth", "token": "t0ken"}

def test_error_frame_shape():
    assert error_frame("r3", "precondition", "needs running target", {"requires_running": True}) == {
        "type": "response", "id": "r3", "ok": False, "result": None,
        "error": {"code": "precondition", "message": "needs running target",
                  "detail": {"requires_running": True}}}

def test_oversized_length_is_rejected():
    reader = FrameReader(max_frame_bytes=64)
    try:
        reader.feed((1 << 20).to_bytes(4, "big"))
    except ValueError as exc:
        assert "frame too large" in str(exc)
    else:
        raise AssertionError("expected ValueError")
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `uv run pytest tests/test_protocol.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'gef_mcp'`

- [ ] **Step 3: Create the package and protocol module**

`pyproject.toml`: project `gef-mcp`, version `0.1.0`, `requires-python = ">=3.14"`, `[project.optional-dependencies] server = ["mcp>=1.2"]`, `[dependency-groups] dev = ["pytest>=9"]`, `[tool.pytest.ini_options] testpaths = ["tests"]`, `[build-system] requires = ["hatchling"]`, `[tool.hatch.build.targets.wheel] packages = ["src/gef_mcp"]`. `src/gef_mcp/__init__.py` is empty. `tests/conftest.py` is empty.

`src/gef_mcp/protocol.py` implements the interfaces above: `encode_frame` writes `len(json_bytes).to_bytes(4, "big") + json_bytes`; `FrameReader.__init__(self, max_frame_bytes: int = 8 * 1024 * 1024)` buffers bytes, raises `ValueError("frame too large: …")` when a declared length exceeds the limit, and `feed` returns every complete frame decoded as a dict.

- [ ] **Step 4: Run the test to verify it passes**

Run: `uv run pytest tests/test_protocol.py -v`
Expected: PASS (5 tests)

- [ ] **Step 5: Commit**

```bash
git checkout -b feat/foundation
git add pyproject.toml src/gef_mcp/__init__.py src/gef_mcp/protocol.py tests/conftest.py tests/test_protocol.py
git commit -m "feat: project scaffolding and length-prefixed JSON protocol"
```

---

### Task 2: Agent bridge — socket, main-thread dispatch, cancel, auth

**Files:**
- Create: `src/gef_mcp/agent/__init__.py`
- Create: `src/gef_mcp/agent/bridge.py`
- Create: `tests/test_bridge.py`

**Interfaces:**
- Consumes: `gef_mcp.protocol` frames from Task 1.
- Produces: `class Bridge` with `__init__(self, socket_path: str, token: str, *, executor: Callable[[Callable[[], None]], None], handler: Callable[[str, dict], dict], on_cancel: Callable[[], None] | None = None, clock: Callable[[], float] = time.monotonic)`, `start() -> None`, `stop() -> None`, `address() -> str`. `handler(method, params)` runs **on the main thread** and returns the result dict; raising `BridgeError(code, message, detail)` produces an error frame. `executor` is `gdb.post_event` in production and a queue-draining stub in tests. `on_cancel` is called from the socket thread (production: `os.kill(os.getpid(), signal.SIGINT)`). Timeouts: a `command` request may carry `params["timeout"]`; when it elapses, the bridge calls `on_cancel` and answers with error code `timeout`.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_bridge.py
import queue, socket, threading, time
import pytest
from gef_mcp.agent.bridge import Bridge, BridgeError
from gef_mcp.protocol import FrameReader, encode_frame, auth_frame, request_frame

class MainThread:
    """Stands in for gdb.post_event: a queue a 'main thread' drains."""
    def __init__(self): self.q = queue.Queue()
    def __call__(self, fn): self.q.put(fn)
    def drain(self, timeout=2.0):
        fn = self.q.get(timeout=timeout); fn()

def start_bridge(handler, **kw):
    main = MainThread()
    path = f"/tmp/gef-mcp-test-{time.monotonic_ns()}.sock"
    bridge = Bridge(path, "secret", executor=main, handler=handler, **kw)
    bridge.start()
    return bridge, main, path

def call(path, token, method, params, read_timeout=5.0):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(read_timeout)
    s.connect(path); s.sendall(encode_frame(auth_frame(token)))
    s.sendall(encode_frame(request_frame("r1", method, params)))
    reader = FrameReader(); frames = []
    while not frames:
        frames = reader.feed(s.recv(65536))
    s.close(); return frames[0]

def test_request_is_handled_on_the_main_thread():
    seen = {}
    def handler(method, params):
        seen["thread"] = threading.current_thread().name
        return {"echo": params["command"]}
    bridge, main, path = start_bridge(handler)
    result = {}
    t = threading.Thread(target=lambda: result.update(call(path, "secret", "command", {"command": "vmmap"})))
    t.start(); main.drain(); t.join(5)
    bridge.stop()
    assert result["ok"] is True and result["result"] == {"echo": "vmmap"}
    assert seen["thread"] != t.name          # handler ran on the draining thread, not the socket thread

def test_unauthenticated_connection_is_refused():
    bridge, main, path = start_bridge(lambda m, p: {"ok": True})
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(5)
    s.connect(path); s.sendall(encode_frame(auth_frame("wrong")))
    data = s.recv(65536); s.close(); bridge.stop()
    assert b"auth" in data.lower() or data == b""   # refused: error frame or closed

def test_handler_error_becomes_an_error_frame():
    def handler(method, params):
        raise BridgeError("precondition", "needs a running target", {"requires_running": True})
    bridge, main, path = start_bridge(handler)
    result = {}
    t = threading.Thread(target=lambda: result.update(call(path, "secret", "command", {"command": "heap chunks"})))
    t.start(); main.drain(); t.join(5); bridge.stop()
    assert result["ok"] is False
    assert result["error"]["code"] == "precondition"
    assert result["error"]["detail"] == {"requires_running": True}

def test_command_timeout_cancels_and_reports():
    cancelled = threading.Event()
    gate = threading.Event()
    def handler(method, params):
        gate.wait(5)                      # simulates a command that never returns
        return {"output": "late"}
    bridge, main, path = start_bridge(handler, on_cancel=cancelled.set)
    result = {}
    t = threading.Thread(target=lambda: result.update(
        call(path, "secret", "command", {"command": "kwalk rbtree", "timeout": 0.3})))
    t.start()
    main.drain()                          # handler is now blocked on the main thread
    t.join(6); bridge.stop(); gate.set()
    assert cancelled.is_set()
    assert result["ok"] is False and result["error"]["code"] == "timeout"
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `uv run pytest tests/test_bridge.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'gef_mcp.agent'`

- [ ] **Step 3: Implement the bridge**

`src/gef_mcp/agent/__init__.py` is empty. `bridge.py` defines `BridgeError(Exception)` with `code`, `message`, `detail`, and `Bridge`:

- `start()` binds a `0600` UNIX socket at `socket_path` (unlinking a stale file first), starts an accept thread; each connection gets a reader thread.
- A connection's first frame must be `{"type": "auth", "token": …}` matching `token`; otherwise send an error frame (`code="auth"`) and close. No handler runs for an unauthenticated connection.
- For each `request` frame: build a `queue.Queue` result slot, submit `executor(lambda: self._run(slot, method, params))`. If `params` has `timeout`, arm a `threading.Timer` that calls `on_cancel()` and fills the slot with a `timeout` error if the slot is still empty.
- `_run` calls `handler(method, params)` inside `try`, converting `BridgeError` to an error frame and any other exception to `code="internal"` with the exception text; it writes the response only if the slot is still empty (a timeout may already have answered).
- `stop()` closes the listener, joins threads with a 1s timeout, and unlinks the socket.

- [ ] **Step 4: Run the test to verify it passes**

Run: `uv run pytest tests/test_bridge.py -v`
Expected: PASS (4 tests)

- [ ] **Step 5: Commit**

```bash
git add src/gef_mcp/agent/__init__.py src/gef_mcp/agent/bridge.py tests/test_bridge.py
git commit -m "feat(agent): authenticated socket bridge with main-thread dispatch, timeouts and cancel"
```

---

### Task 3: Agent introspection — registry to catalog entries

**Files:**
- Create: `src/gef_mcp/agent/introspect.py`
- Create: `tests/test_introspect.py`

**Interfaces:**
- Produces: `build_catalog(commands: Mapping[str, Any]) -> list[dict]`; `parser_to_schema(parser: argparse.ArgumentParser) -> dict`; `decode_preconditions(decorators: Iterable[Any]) -> dict`.

  Entry dict keys: `name`, `aliases`, `category`, `summary`, `doc`, `example`, `note`, `syntax`, `schema`, `preconditions`.

  Precondition dict keys, all present always: `requires_running` (bool), `requires_local_target` (bool), `requires_kernel` (bool), `kernel_or_kpti_disabled` (bool), `requires_arch_set` (bool), `kvm_disabled` (bool), `smp_disabled` (bool), `required_modes` (list[str]), `excluded_modes` (list[str]), `required_archs` (list[str]), `excluded_archs` (list[str]), `modules` (list[str]), `timeout` (float | None).

  Decorator names arrive as strings such as `"Decorator.only_if_gdb_running"`, `"Decorator.exclude_specific_gdb_mode"`, `"ModuleLoader.load_capstone"`; map the suffix after the last dot. Module loaders map to module names: `load_capstone` → `capstone`, `load_unicorn` → `unicorn`, `load_ropper` → `ropper`, `load_keystone` → `keystone`.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_introspect.py
import argparse
from gef_mcp.agent.introspect import build_catalog, parser_to_schema, decode_preconditions

class FakeCommand:
    _cmdline_ = "heap chunks"
    _category_ = "05-a. Heap - Glibc"
    _example_ = "heap chunks\nheap chunks -a 0x1000"
    _note_ = "tcache annotations"
    _aliases_ = ["chunks"]
    __doc__ = "Show heap chunks.\n\nLong body."
    def __init__(self):
        self.parser = argparse.ArgumentParser(prog="heap chunks")
        self.parser.add_argument("location", nargs="?")
        self.parser.add_argument("-a", "--arena-addr", type=int)
        self.parser.add_argument("--no-pager", action="store_true")
    def do_invoke(self, args): pass
    do_invoke.gef_decorators = [
        ("Decorator.only_if_gdb_running", ()),
        ("Decorator.exclude_specific_gdb_mode", ("qemu-system", "kgdb")),
        ("Decorator.require_arch_set", ()),
        ("ModuleLoader.load_capstone", ()),
    ]

class BareCommand:
    _cmdline_ = "mystery"
    __doc__ = None

def test_entry_carries_metadata_schema_and_preconditions():
    entry = build_catalog({"heap chunks": FakeCommand()})[0]
    assert entry["name"] == "heap chunks"
    assert entry["aliases"] == ["chunks"]
    assert entry["category"] == "05-a. Heap - Glibc"
    assert entry["summary"] == "Show heap chunks."
    assert entry["example"].startswith("heap chunks")
    assert entry["note"] == "tcache annotations"
    assert entry["preconditions"]["requires_running"] is True
    assert entry["preconditions"]["excluded_modes"] == ["qemu-system", "kgdb"]
    assert entry["preconditions"]["requires_arch_set"] is True
    assert entry["preconditions"]["modules"] == ["capstone"]
    assert entry["preconditions"]["timeout"] is None

def test_schema_describes_arguments():
    schema = parser_to_schema(FakeCommand().parser)
    assert schema["type"] == "object"
    assert schema["properties"]["location"] == {"type": "string"}
    assert schema["properties"]["arena_addr"] == {"type": "integer"}
    assert schema["properties"]["no_pager"] == {"type": "boolean"}
    assert "help" not in schema["properties"]["location"]

def test_entry_survives_command_without_parser_or_decorators():
    entry = build_catalog({"mystery": BareCommand()})[0]
    assert entry["name"] == "mystery"
    assert entry["schema"] == {"type": "object", "properties": {}}
    assert entry["preconditions"]["requires_running"] is False
    assert entry["preconditions"]["modules"] == []
    assert entry["aliases"] == [] and entry["example"] == "" and entry["note"] == ""

def test_timeout_decorator_is_decoded():
    pre = decode_preconditions([("Decorator.timeout", (5.0,))])
    assert pre["timeout"] == 5.0
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `uv run pytest tests/test_introspect.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'gef_mcp.agent.introspect'`

- [ ] **Step 3: Implement introspection**

`build_catalog` iterates the mapping, using `getattr(obj, …, default)` for every attribute so a foreign revision cannot crash it: `_aliases_` defaults to `[]`, `_example_`/`_note_`/`_category_` to `""`, `__doc__` to `""`, `summary` is the first non-empty line of the docstring. `parser` is read with `getattr(obj, "parser", None)`; a missing parser yields `{"type": "object", "properties": {}}`. Decorators are read from `do_invoke` then `invoke`, whichever carries `gef_decorators`.

`parser_to_schema` walks `parser._actions`, skipping `_HelpAction` and any action whose dest is `None`; maps `_StoreTrueAction`/`_StoreFalseAction` → `{"type": "boolean"}`, `type=int` → `integer`, `type=float` → `number`, everything else → `string`; positional actions (no option strings) become required properties; `nargs="?"` positionals are not required. If the parser has subparsers, add a `subcommand` string property listing the choices. Never raise: on any exception return `{"type": "object", "properties": {}}`.

`decode_preconditions` maps decorator suffixes to the keys above; `only_if_specific_gdb_mode` / `exclude_specific_gdb_mode` / `only_if_specific_arch` / `exclude_specific_arch` take their tuple argument as the list; `only_if_in_kernel_or_kpti_disabled` and `in_kernel_or_kpti_disabled` set `kernel_or_kpti_disabled`; `timeout` takes `args[0]` as a float. Unknown decorators are ignored.

- [ ] **Step 4: Run the test to verify it passes**

Run: `uv run pytest tests/test_introspect.py -v`
Expected: PASS (4 tests)

- [ ] **Step 5: Commit**

```bash
git add src/gef_mcp/agent/introspect.py tests/test_introspect.py
git commit -m "feat(agent): registry introspection with generated schemas and preconditions"
```

---

### Task 4: Agent runner, state snapshot and events

**Files:**
- Create: `src/gef_mcp/agent/runner.py`
- Create: `src/gef_mcp/agent/state.py`
- Create: `src/gef_mcp/agent/events.py`
- Create: `tests/test_runner.py`
- Create: `tests/test_state.py`
- Create: `tests/test_events.py`

**Interfaces:**
- Produces:
  - `runner.py`: `strip_ansi(text: str) -> str`; `class CommandRunner` with `__init__(self, execute: Callable[[str], str])` and `run(self, command: str) -> dict` returning `{"ok": bool, "output": str, "error": str | None}`; `execute` is `lambda cmd: gdb.execute(cmd, from_tty=False, to_string=True)` in production.
  - `state.py`: `snapshot(gdb_mod: Any, gef_mod: Any | None) -> dict` with keys `gdb_version`, `python_version`, `gef_path`, `gef_rc`, `gef_temp_dir`, `mode`, `arch`, `running`, `pid`, `threads`, `inferiors`, `breakpoints`.
  - `events.py`: `class EventQueue` with `push(kind: str, data: dict) -> None`, `drain() -> list[dict]`, `__len__`; `install(gdb_mod: Any, queue: EventQueue) -> None` hooking `stop`, `cont`, `exited`, `new_objfile`, `breakpoint_created`, `breakpoint_deleted`, `inferior_created`, `inferior_exit`.
- Consumes: nothing from earlier tasks except the protocol shape for event payloads (`{"kind": …, "data": …}`).

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_runner.py
from gef_mcp.agent.runner import CommandRunner, strip_ansi

def test_strip_ansi_removes_colour_and_keeps_text():
    assert strip_ansi("\x1b[1;31mred\x1b[0m plain") == "red plain"

def test_run_captures_output_and_reports_success():
    runner = CommandRunner(lambda cmd: "chunk 0x1\n")
    assert runner.run("heap chunks") == {"ok": True, "output": "chunk 0x1\n", "error": None}

def test_run_converts_gdb_error_to_failed_result():
    class GdbError(Exception): pass
    def boom(cmd): raise GdbError("Selected thread is running.")
    assert CommandRunner(boom).run("info registers") == {
        "ok": False, "output": "", "error": "Selected thread is running."}

def test_run_strips_ansi_from_output():
    assert CommandRunner(lambda cmd: "\x1b[32mok\x1b[0m").run("gef status")["output"] == "ok"
```

```python
# tests/test_state.py
from gef_mcp.agent.state import snapshot

class FakeInferior:
    pid = 4321
    num = 1
    def threads(self): return [object(), object()]

class FakeGdb:
    VERSION = "17.1"
    class events: pass
    def selected_inferior(self): return FakeInferior()
    def selected_thread(self): return object()
    def breakpoints(self): return []
    def inferiors(self): return [FakeInferior()]

class FakeGef:
    GEF_FILEPATH = "/managed/gef/gef.py"
    GEF_RC = "/managed/rc/s1.gef.rc"
    GEF_TEMP_DIR = "/managed/tmp/s1/gef"
    def is_qemu_system(self): return False
    def is_kgdb(self): return False
    def is_remote_debug(self): return True
    def is_wine(self): return False
    def is_vmware(self): return False
    def get_arch(self): return "x86_64"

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
```

```python
# tests/test_events.py
from gef_mcp.agent.events import EventQueue

def test_queue_is_bounded_and_drains_in_order():
    q = EventQueue(maxlen=2)
    q.push("stop", {"reason": "SIGINT"}); q.push("resume", {}); q.push("exit", {"code": 0})
    assert len(q) == 2
    assert q.drain() == [{"kind": "resume", "data": {}}, {"kind": "exit", "data": {"code": 0}}]
    assert q.drain() == []
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/test_runner.py tests/test_state.py tests/test_events.py -v`
Expected: FAIL — modules not found

- [ ] **Step 3: Implement runner, state and events**

`strip_ansi` uses the regex `\x1b\[[0-9;?]*[ -/]*[@-~]`. `CommandRunner.run` calls `execute(command)`, strips ANSI from the result, and returns the success dict; on exception it returns `{"ok": False, "output": "", "error": str(exc)}` — never raises.

`snapshot` reads every field defensively with `getattr`/`try`. `mode` is the first true of: `is_qemu_system()` → `"qemu-system"`, `is_kgdb()` → `"kgdb"`, `is_vmware()` → `"vmware"`, `is_wine()` → `"wine"`, `is_remote_debug()` → `"qemu-user"`, otherwise `"userspace"` when a pid exists and `"none"` when it does not; if the helpers are absent, `"unknown"`. `running` is `False` whenever the thread cannot be read or the mode is `"none"`. `breakpoints` is a list of `{"number":…, "location":…, "enabled":…}` built from `gdb_mod.breakpoints()`, or `[]` on failure.

`EventQueue` wraps a `collections.deque(maxlen=…)`. `install` connects each `gdb.events.*` hook to a small adapter that pushes a JSON-safe payload (for `stop`: `{"reason": str(event.stop_signal or ""), "thread": …}`; for `exited`: `{"code": event.exit_code}`; for breakpoints: number and location) and swallows exceptions so a hook failure never breaks GDB. It must not raise if a hook attribute is missing.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest tests/test_runner.py tests/test_state.py tests/test_events.py -v`
Expected: PASS (7 tests)

- [ ] **Step 5: Commit**

```bash
git add src/gef_mcp/agent/runner.py src/gef_mcp/agent/state.py src/gef_mcp/agent/events.py tests/test_runner.py tests/test_state.py tests/test_events.py
git commit -m "feat(agent): command runner, session state snapshot and gdb event queue"
```

---

### Task 5: Agent entry point and `mcp-serve` command

**Files:**
- Create: `src/gef_mcp_agent.py`
- Create: `src/gef_mcp/agent/loader.py`
- Create: `tests/test_agent_in_gdb.py`

**Interfaces:**
- Consumes: `Bridge` (Task 2), `build_catalog` (Task 3), `CommandRunner`/`snapshot`/`EventQueue` (Task 4), protocol frames (Task 1).
- Produces: `src/gef_mcp_agent.py` — the file a human sources inside GDB (`source /path/to/src/gef_mcp_agent.py`). Sourcing registers a plain GDB command `mcp-serve` and **starts nothing**. `loader.py` exposes `register(gdb_mod, gef_mod) -> None` and `serve(socket_path: str | None = None, token: str | None = None) -> tuple[str, str]` returning `(socket_path, token)`; it handles the `introspect`, `command`, `state`, `cancel` and `ping` methods, and pushes events from the queue.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_agent_in_gdb.py
import os, socket, subprocess, tempfile, textwrap, time
import pytest
from gef_mcp.protocol import FrameReader, encode_frame, auth_frame, request_frame

GDB = os.environ.get("GEF_MCP_TEST_GDB", "gdb")

def gdb_python(script: str, timeout: float = 120.0) -> str:
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as fh:
        fh.write(textwrap.dedent(script)); path = fh.name
    try:
        out = subprocess.run([GDB, "-q", "-nx", "-batch", "-ex", f"python exec(open({path!r}).read())"],
                             capture_output=True, text=True, timeout=timeout)
        return out.stdout + out.stderr
    finally:
        os.unlink(path)

@pytest.mark.integration
def test_sourcing_registers_mcp_serve_without_starting_a_socket():
    src = os.path.abspath("src/gef_mcp_agent.py")
    out = gdb_python(f"""
        import sys
        sys.path.insert(0, {os.path.abspath('src')!r})
        exec(open({src!r}).read())
        import gdb
        print("HAS_CMD", "mcp-serve" in gdb.execute("help", to_string=True))
    """)
    assert "HAS_CMD True" in out

@pytest.mark.integration
def test_serve_answers_state_and_command_requests(tmp_path):
    """A live gdb must sit at its prompt: post_event callbacks only run in gdb's event loop."""
    src = os.path.abspath("src/gef_mcp_agent.py")
    sock = str(tmp_path / "agent.sock")
    init = tmp_path / "start.gdb"
    init.write_text(
        "python import sys; sys.path.insert(0, %r)\n" % os.path.abspath("src")
        + "python exec(open(%r).read())\n" % src
        + "python from gef_mcp.agent import loader; loader.serve(%r, 'tok')\n" % sock
    )
    proc = subprocess.Popen([GDB, "-q", "-nx", "-x", str(init)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    try:
        deadline = time.time() + 30
        while not os.path.exists(sock) and time.time() < deadline:
            time.sleep(0.1)
        assert os.path.exists(sock), "agent socket never appeared"
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(30)
        s.connect(sock)
        s.sendall(encode_frame(auth_frame("tok")))
        s.sendall(encode_frame(request_frame("r1", "state", {})))
        s.sendall(encode_frame(request_frame("r2", "command", {"command": "show version"})))
        reader = FrameReader(); frames = []
        while len(frames) < 2:
            frames += reader.feed(s.recv(1 << 20))
        s.close()
        assert frames[0]["result"]["gdb_version"]
        assert frames[1]["ok"] is True and "GNU gdb" in frames[1]["result"]["output"]
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
```

This test runs GDB **without GEF** (`-nx`), so it exercises the agent plumbing only and never depends on the user's installation; `show version` is a plain GDB command that needs no target.

- [ ] **Step 2: Run the test to verify it fails**

Run: `uv run pytest tests/test_agent_in_gdb.py -v -m integration`
Expected: FAIL — `src/gef_mcp_agent.py` does not exist (or `ModuleNotFoundError: gef_mcp.agent.loader`)

- [ ] **Step 3: Implement the loader and entry point**

`src/gef_mcp_agent.py` is a thin shim: it inserts its own directory (`os.path.dirname(os.path.abspath(__file__))`) into `sys.path`, imports `gef_mcp.agent.loader`, calls `loader.register(gdb, gef_module_or_None)`, and prints nothing on success. It must not start a socket and must not import anything outside the standard library.

`loader.register` defines `McpServe(gdb.Command)` with `__doc__ = "Start the gef-mcp bridge on a local socket."`, registers it as `mcp-serve`, and stores the module reference. `loader.serve(socket_path, token)`:
- defaults `socket_path` to `os.path.join(tempfile.gettempdir(), f"gef-mcp-{os.getpid()}.sock")` and `token` to `secrets.token_hex(16)`;
- builds `CommandRunner(lambda cmd: gdb.execute(cmd, from_tty=False, to_string=True))`, an `EventQueue`, calls `events.install(gdb, queue)` once, and builds the `Bridge` with `executor=gdb.post_event` and `on_cancel=lambda: os.kill(os.getpid(), signal.SIGINT)`;
- the handler answers: `ping` → `{"pong": True}`; `state` → `snapshot(gdb, gef_mod)`; `introspect` → `{"entries": build_catalog(gef_mod.GEF_COMMAND_INSTANCES)}` (empty list when GEF is absent); `command` → `runner.run(params["command"])`; `cancel` → `{"cancelled": True}` after calling the cancel callable; `events` → `{"events": queue.drain()}`;
- returns `(socket_path, token)` and prints both, since a human needs them to hand to the MCP session.

- [ ] **Step 4: Run the test to verify it passes**

Run: `uv run pytest tests/test_agent_in_gdb.py -v -m integration`
Expected: PASS (2 tests). These need GDB with Python and no GEF loaded (`-nx`), so they must not require the user's GEF.

- [ ] **Step 5: Commit**

```bash
git add src/gef_mcp_agent.py src/gef_mcp/agent/loader.py tests/test_agent_in_gdb.py
git commit -m "feat(agent): source-able entry point and mcp-serve command"
```

---

### Task 6: Server-side agent client

**Files:**
- Create: `src/gef_mcp/server/__init__.py`
- Create: `src/gef_mcp/server/client.py`
- Create: `tests/fake_agent.py`
- Create: `tests/test_client.py`

**Interfaces:**
- Consumes: protocol frames (Task 1).
- Produces: `class AgentError(Exception)` with `code`, `message`, `detail`; `class AgentClient` with `__init__(self, socket_path: str, token: str, *, timeout: float = 30.0)`, `connect() -> dict` (returns the agent's hello frame), `request(method: str, params: dict | None = None, *, timeout: float | None = None) -> dict` (raises `AgentError` on an error frame, `TimeoutError` on no response), `close() -> None`. A single connection carries both responses and pushed events; `request` skips event frames while waiting.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_client.py
import threading, time
import pytest
from gef_mcp.server.client import AgentClient, AgentError
from tests.fake_agent import FakeAgent

def test_connect_returns_hello_and_request_returns_result():
    agent = FakeAgent(); agent.start()
    client = AgentClient(agent.path, agent.token)
    hello = client.connect()
    assert hello["protocol"] == 1 and hello["agent"]["gdb_version"] == "17.1"
    assert client.request("command", {"command": "vmmap"})["output"] == "fake output"
    client.close(); agent.stop()

def test_error_frame_raises_agent_error_with_detail():
    agent = FakeAgent(responses={"command": {"error": {"code": "precondition",
                                                      "message": "needs a running target",
                                                      "detail": {"requires_running": True}}}})
    agent.start(); client = AgentClient(agent.path, agent.token); client.connect()
    with pytest.raises(AgentError) as exc:
        client.request("command", {"command": "heap chunks"})
    assert exc.value.code == "precondition"
    assert exc.value.detail == {"requires_running": True}
    client.close(); agent.stop()

def test_events_do_not_block_a_pending_response():
    agent = FakeAgent(push_events=[{"kind": "stop", "data": {"reason": "SIGINT"}}])
    agent.start(); client = AgentClient(agent.path, agent.token); client.connect()
    result = client.request("state")
    assert "gdb_version" in result
    client.close(); agent.stop()

def test_wrong_token_is_rejected_at_connect():
    agent = FakeAgent(); agent.start()
    client = AgentClient(agent.path, "not-the-token")
    with pytest.raises(AgentError) as exc:
        client.connect()
    assert exc.value.code == "auth"
    agent.stop()
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `uv run pytest tests/test_client.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'gef_mcp.server'`

- [ ] **Step 3: Implement the client and the fake agent**

`tests/fake_agent.py` provides `FakeAgent(socket_path=None, token="tok", responses=None, push_events=())` with `start()`, `stop()`, `path`, `token`. It binds a UNIX socket in a temp dir, answers `auth` (rejecting a wrong token with an `auth` error frame), sends a hello frame `{"type": "hello", "protocol": 1, "agent": {"gdb_version": "17.1"}}`, then for each request replies with `responses.get(method, {"ok": True, "output": "fake output"})`, optionally preceded by the configured event frames. It runs on a daemon thread.

`client.py` implements `AgentClient`: connect, send the auth frame, read until the hello frame arrives (error frame → `AgentError`), then for each request write a `request_frame` with a fresh id and read frames until the matching response id arrives, discarding and buffering event frames. `AgentError` carries `code`, `message`, `detail`.

- [ ] **Step 4: Run the test to verify it passes**

Run: `uv run pytest tests/test_client.py -v`
Expected: PASS (4 tests)

- [ ] **Step 5: Commit**

```bash
git add src/gef_mcp/server/__init__.py src/gef_mcp/server/client.py tests/fake_agent.py tests/test_client.py
git commit -m "feat(server): agent client with auth, error mapping and event buffering"
```

---

### Task 7: Managed GEF provisioning

**Files:**
- Create: `src/gef_mcp/server/provision.py`
- Create: `tests/test_provision.py`

**Interfaces:**
- Produces:
  - `MANAGED_HOME_ENV = "GEF_MCP_HOME"`; `default_home() -> Path` (`${GEF_MCP_HOME}` or `${XDG_DATA_HOME:-~/.local/share}/gef-mcp`).
  - `@dataclass(frozen=True) class GefInstance`: `root: Path`, `repo: Path`, `commit: str`, `venv: Path`, `python: Path`, `gef_path: Path`.
  - `ensure_instance(home: Path | None = None, *, repo_url: str = "https://github.com/bata24/gef", ref: str | None = None, runner: Callable[[list[str]], subprocess.CompletedProcess] = subprocess.run) -> GefInstance` — idempotent; clones on first use, otherwise verifies the checkout matches the lock and returns it.
  - `write_session_init(instance: GefInstance, session_id: str, agent_path: Path) -> Path` — writes `init/<session_id>.gdb` and returns it.
  - `session_env(instance: GefInstance, session_id: str) -> dict[str, str]` — returns `GEF_RC`, `TMPDIR`, `NO_COLOR`, `PATH`-preserving env additions; creates `rc/<session_id>.gef.rc` and `tmp/<session_id>/` (mode `0700`).
  - `read_lock(home: Path) -> dict | None`; `write_lock(home: Path, data: dict) -> None`.
  - `lock_path(home: Path) -> Path`.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_provision.py
import os, stat, subprocess
from pathlib import Path
import pytest
from gef_mcp.server import provision

def make_source_repo(tmp: Path) -> Path:
    src = tmp / "src"; src.mkdir()
    (src / "gef.py").write_text("# fake gef\n")
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@e",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@e"}
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=src, check=True, env=env)
    subprocess.run(["git", "add", "."], cwd=src, check=True, env=env)
    subprocess.run(["git", "commit", "-qm", "init"], cwd=src, check=True, env=env)
    return src

def test_ensure_instance_clones_pins_and_is_idempotent(tmp_path):
    src = make_source_repo(tmp_path)
    home = tmp_path / "home"
    first = provision.ensure_instance(home, repo_url=str(src), runner=_no_venv_runner)
    assert (first.repo / "gef.py").exists()
    assert provision.read_lock(home)["commit"] == first.commit
    second = provision.ensure_instance(home, repo_url=str(src), runner=_no_venv_runner)
    assert second.commit == first.commit and second.repo == first.repo

def test_session_env_isolates_rc_and_tmp(tmp_path):
    src = make_source_repo(tmp_path); home = tmp_path / "home"
    inst = provision.ensure_instance(home, repo_url=str(src), runner=_no_venv_runner)
    env = provision.session_env(inst, "s1")
    assert env["GEF_RC"] == str(home / "rc" / "s1.gef.rc")
    assert env["TMPDIR"] == str(home / "tmp" / "s1")
    assert env["NO_COLOR"] == "1"
    assert (home / "rc" / "s1.gef.rc").exists()
    assert stat.S_IMODE(os.stat(home / "tmp" / "s1").st_mode) == 0o700
    assert str(Path.home() / ".gef.rc") not in env.values()

def test_session_init_loads_managed_gef_and_agent(tmp_path):
    src = make_source_repo(tmp_path); home = tmp_path / "home"
    inst = provision.ensure_instance(home, repo_url=str(src), runner=_no_venv_runner)
    init = provision.write_session_init(inst, "s1", tmp_path / "agent.py")
    text = init.read_text()
    assert str(inst.gef_path) in text
    assert "from gef import *" in text and "Gef.main()" in text
    assert str(tmp_path / "agent.py") in text
    assert "gef config context.enable False" in text
    assert "gef config gef.disable_color True" in text
    assert "gef config gef.always_no_pager True" in text

def test_stale_lockfile_is_reported_not_fatal(tmp_path):
    home = tmp_path / "home"; home.mkdir(parents=True)
    provision.write_lock(home, {"commit": "deadbeef", "repo_url": "x"})
    with pytest.raises(provision.ProvisionError) as exc:
        provision.ensure_instance(home, repo_url=str(make_source_repo(tmp_path)),
                                  runner=_no_venv_runner)
    assert "lock" in str(exc.value).lower()

def _no_venv_runner(cmd, **kw):
    """Skip venv creation: the fake repo has no dependencies."""
    if cmd[:2] == ["git", "clone"] or cmd[0] == "git":
        return subprocess.run(cmd, **kw)
    raise AssertionError(f"unexpected command: {cmd}")
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `uv run pytest tests/test_provision.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'gef_mcp.server.provision'`

- [ ] **Step 3: Implement provisioning**

`ensure_instance`:
- creates `home`, `home/gef`, `home/init`, `home/rc`, `home/tmp`;
- if `home/gef/.git` is absent and a lock exists → raise `ProvisionError` mentioning the lock (stale lock is reported, never silently repaired);
- clones with `git clone --quiet <repo_url> <home/gef>` when absent, then `git -C <home/gef> rev-parse HEAD` for the commit, checking out `ref` when given;
- creates `home/gef/venv-gef` with `python3 -m venv` when absent and installs `capstone`, `unicorn`, `keystone-engine`, `ropper` with `<venv>/bin/pip install --quiet`; a non-zero exit is a warning recorded in the lock (`"deps": "partial"`), not a failure — GEF degrades per-command and the catalog reports module preconditions;
- writes the lock `{"repo_url", "commit", "fetched_at", "python", "deps"}`.

`write_session_init` writes a gdb init file containing, in order: `set pagination off`, `set confirm off`, a `python` block that inserts `str(instance.repo)` into `sys.path`, runs `from gef import *` and `Gef.main()`, then `source <agent_path>`, then the three `gef config` lines from the test. Returns the path.

`session_env` creates `rc/<session_id>.gef.rc` (empty file) and `tmp/<session_id>/` with mode `0700`, and returns `{"GEF_RC": …, "TMPDIR": …, "NO_COLOR": "1"}`. It never returns or touches any path under the user's home config.

- [ ] **Step 4: Run the test to verify it passes**

Run: `uv run pytest tests/test_provision.py -v`
Expected: PASS (4 tests)

- [ ] **Step 5: Commit**

```bash
git add src/gef_mcp/server/provision.py tests/test_provision.py
git commit -m "feat(server): managed pinned GEF instance with isolated rc and tmp"
```

---

### Task 8: Session manager — owned spawn and remote attach

**Files:**
- Create: `src/gef_mcp/server/sessions.py`
- Create: `tests/test_sessions.py`

**Interfaces:**
- Consumes: `AgentClient` (Task 6), `provision` (Task 7).
- Produces: `@dataclass class Session` with `id: str`, `kind: str` (`"owned"` | `"remote"`), `client: AgentClient`, `capabilities: frozenset[str]`, `hello: dict`; `class SessionManager` with `__init__(self, *, home: Path | None = None, capabilities: frozenset[str] = frozenset({"read"}), agent_path: Path | None = None)`, `create_owned(self, program: str | None = None, args: list[str] | None = None) -> Session`, `attach_remote(self, socket_path: str, token: str) -> Session`, `get(self, session_id: str | None = None) -> Session` (raises `KeyError` when unknown; `None` means current), `set_current(self, session_id: str) -> None`, `close(self, session_id: str) -> None`, `close_all(self) -> None`, `sessions() -> list[Session]`.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_sessions.py
import os, subprocess, sys
from pathlib import Path
import pytest
from gef_mcp.server.sessions import SessionManager
from tests.fake_agent import FakeAgent

def test_remote_attach_sets_current_and_close_leaves_no_session():
    agent = FakeAgent(); agent.start()
    mgr = SessionManager(agent_path=Path("src/gef_mcp_agent.py"))
    session = mgr.attach_remote(agent.path, agent.token)
    assert session.kind == "remote"
    assert mgr.get() is session                      # current pointer
    assert mgr.get(session.id) is session
    mgr.close(session.id)
    with pytest.raises(KeyError):
        mgr.get(session.id)
    agent.stop()

def test_unknown_session_raises_keyerror():
    mgr = SessionManager(agent_path=Path("src/gef_mcp_agent.py"))
    with pytest.raises(KeyError):
        mgr.get("nope")

@pytest.mark.integration
def test_owned_session_spawns_gdb_against_managed_gef(tmp_path):
    mgr = SessionManager(home=tmp_path / "home", agent_path=Path("src/gef_mcp_agent.py").resolve())
    session = mgr.create_owned(program="/bin/true")
    try:
        state = session.client.request("state")
        assert state["gdb_version"]
        out = session.client.request("command", {"command": "gef help -n"})
        assert out["ok"] is True and "gef" in out["output"]
        entries = session.client.request("introspect")["entries"]
        assert len(entries) > 400                    # the fork's surface, not a stub
    finally:
        mgr.close_all()
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `uv run pytest tests/test_sessions.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'gef_mcp.server.sessions'`

- [ ] **Step 3: Implement the session manager**

`create_owned`:
- calls `provision.ensure_instance(self._home)` and `provision.write_session_init(...)` / `session_env(...)`;
- builds the command `["gdb", "-q", "-nx", "-x", str(init)]` plus `program` and `args` when given, and spawns it with `subprocess.Popen(..., env={**os.environ, **session_env}, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)` — the stdin pipe **must stay open**, because GDB has to remain at its prompt for `gdb.post_event` callbacks to run;
- waits for the agent's socket to appear by polling `provision` for the expected path (`tmp/<session_id>/agent.sock`) with a 30s budget, then reads the token from `tmp/<session_id>/agent.token` (both written by the init file's `python` block, which calls `loader.serve(path, token)`) — the token file must be mode `0600`;
- connects an `AgentClient` and returns a `Session` with `kind="owned"`.

`attach_remote` connects an `AgentClient` to the given socket and token and returns a `Session` with `kind="remote"`.

`close` closes the client; for owned sessions it also closes the child's stdin, terminates the spawned process (`terminate()`, then `kill()` after 3s) and removes the session's tmp dir. `close_all` closes everything. `get(None)` returns the current session, raising `KeyError("no current session")` when none exists.

The init file written by provisioning must additionally create the agent socket and token files under the session tmp dir; update Task 7's `write_session_init` accordingly (add a `python` block that calls `loader.serve(socket_path, token)` and writes the token to `agent.token` with mode `0600`) and keep its existing assertions passing.

- [ ] **Step 4: Run the test to verify it passes**

Run: `uv run pytest tests/test_sessions.py -v` then `uv run pytest tests/test_sessions.py -v -m integration`
Expected: PASS (2 unit tests, 1 integration test). The integration test clones the fork from GitHub on first run and needs network.

- [ ] **Step 5: Commit**

```bash
git add src/gef_mcp/server/sessions.py src/gef_mcp/server/provision.py tests/test_sessions.py
git commit -m "feat(server): owned and remote sessions against the managed GEF instance"
```

---

### Task 9: Catalog model and state-aware search

**Files:**
- Create: `src/gef_mcp/server/catalog.py`
- Create: `tests/test_catalog.py`

**Interfaces:**
- Consumes: entry dicts from Task 3's `build_catalog`.
- Produces: `@dataclass(frozen=True) class CatalogEntry` with fields `name`, `aliases`, `category`, `summary`, `doc`, `example`, `note`, `syntax`, `schema`, `preconditions`; `class Catalog` with `from_entries(entries: list[dict]) -> Catalog`, `get(name: str) -> CatalogEntry | None` (also resolves aliases), `names() -> list[str]`, `search(query: str, state: dict | None = None, limit: int = 10) -> list[CatalogEntry]`.

  Ranking: token overlap between the query and `name + aliases + category + summary + doc`, with a ×3 weight on name/alias token matches and ×1.5 on category; ties break on shorter names. `state` filtering drops an entry when its preconditions contradict the state: `requires_running` and `state["running"] is False`; `required_modes` non-empty and `state["mode"]` not in it; `excluded_modes` contains `state["mode"]`; `requires_kernel` and `state.get("kernel")` is not True; `requires_arch_set` and `state["arch"] is None`; `required_archs` non-empty and `state["arch"]` not in it; `excluded_archs` contains `state["arch"]`. Filtering happens before ranking; a query with no matches returns `[]`.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_catalog.py
from gef_mcp.server.catalog import Catalog

ENTRIES = [
    {"name": "heap chunks", "aliases": ["chunks"], "category": "05-a. Heap - Glibc",
     "summary": "Show heap chunks.", "doc": "Show heap chunks with tcache annotations.",
     "example": "heap chunks", "note": "", "syntax": "usage: heap chunks",
     "schema": {"type": "object", "properties": {}},
     "preconditions": {"requires_running": True, "requires_kernel": False,
                       "requires_arch_set": True, "required_modes": [], "excluded_modes": ["kgdb"],
                       "required_archs": [], "excluded_archs": [], "modules": [], "timeout": None}},
    {"name": "checksec", "aliases": [], "category": "01-a. Debugging Support - Context",
     "summary": "Check binary protections.", "doc": "Checksec.", "example": "", "note": "",
     "syntax": "usage: checksec", "schema": {"type": "object", "properties": {}},
     "preconditions": {"requires_running": False, "requires_kernel": False,
                       "requires_arch_set": False, "required_modes": [], "excluded_modes": [],
                       "required_archs": [], "excluded_archs": [], "modules": [], "timeout": None}},
    {"name": "kwalk rbtree", "aliases": [], "category": "06-g. Qemu-system/KGDB Cooperation",
     "summary": "Walk a kernel rbtree.", "doc": "Walk a kernel rbtree.", "example": "", "note": "",
     "syntax": "usage: kwalk rbtree", "schema": {"type": "object", "properties": {}},
     "preconditions": {"requires_running": True, "requires_kernel": True,
                       "requires_arch_set": False, "required_modes": ["qemu-system", "kgdb"],
                       "excluded_modes": [], "required_archs": [], "excluded_archs": [],
                       "modules": [], "timeout": None}},
]

def test_search_ranks_name_matches_first():
    cat = Catalog.from_entries(ENTRIES)
    assert [e.name for e in cat.search("heap chunks")][:1] == ["heap chunks"]
    assert cat.search("protections")[0].name == "checksec"

def test_state_filter_hides_commands_that_cannot_run():
    cat = Catalog.from_entries(ENTRIES)
    stopped = {"running": False, "mode": "userspace", "arch": "x86_64", "kernel": False}
    names = [e.name for e in cat.search("heap", state=stopped)]
    assert "heap chunks" not in names            # needs a running target

    kgdb = {"running": True, "mode": "kgdb", "arch": "x86_64", "kernel": True}
    assert "kwalk rbtree" in [e.name for e in cat.search("rbtree", state=kgdb)]
    assert "heap chunks" not in [e.name for e in cat.search("heap", state=kgdb)]  # excluded mode

def test_alias_lookup_and_missing_name():
    cat = Catalog.from_entries(ENTRIES)
    assert cat.get("chunks").name == "heap chunks"
    assert cat.get("nope") is None

def test_empty_query_returns_nothing_and_limit_is_respected():
    cat = Catalog.from_entries(ENTRIES)
    assert cat.search("") == []
    assert len(cat.search("a", limit=1)) <= 1
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `uv run pytest tests/test_catalog.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'gef_mcp.server.catalog'`

- [ ] **Step 3: Implement the catalog**

Tokenise with `re.findall(r"[a-z0-9_]+", text.lower())`. Score = Σ over query tokens of (3 if the token appears in name/alias tokens else 0) + (1.5 if in category tokens else 0) + (1 if in summary/doc tokens else 0); an entry must score > 0 to be returned. Apply the state filter first, then sort by `(-score, len(name))`, then `limit`.

- [ ] **Step 4: Run the test to verify it passes**

Run: `uv run pytest tests/test_catalog.py -v`
Expected: PASS (4 tests)

- [ ] **Step 5: Commit**

```bash
git add src/gef_mcp/server/catalog.py tests/test_catalog.py
git commit -m "feat(server): catalog model with state-filtered search"
```

---

### Task 10: Policy — classification, capability gate, audit

**Files:**
- Create: `src/gef_mcp/server/policy.py`
- Create: `tests/test_policy.py`

**Interfaces:**
- Produces: constants `READ = "read"`, `MUTATE = "mutate-target"`, `FS_WRITE = "fs-write"`, `PROCESS = "process-control"`, `HOST = "host"`; `class PolicyError(Exception)` with `code` and `message`; `classify_gef_command(name: str, syntax: str = "", doc: str = "") -> str`; `classify_gdb_command(command: str) -> str | None` (`None` means denied as unrecognised); `GDB_READ_VERBS: frozenset[str]`; `class AuditLog` with `record(session_id: str, tool: str, arguments: dict, outcome: str) -> None` and `entries() -> list[dict]`; `check(classification: str, *, granted: frozenset[str], allow_mutation: bool) -> None` raising `PolicyError`.

  Rules: `classify_gef_command` returns `HOST` when the text mentions a shell, network fetch or module load (`shell`, `v8 --load-v8-gdbinit`, `load-gdbinit`, `install`, `tmux-setup`); `PROCESS` when the name matches `run`, `attach`, `detach`, `kill`, `kill-threads`, `start`; `FS_WRITE` when the name or syntax contains an output path (`dump`, `save`, `-o`, `--output`, `output-dir`); `MUTATE` when the name or syntax contains a write marker (`patch`, `write`, `set`, `mprotect`, `mmap`, `munmap`, `call`, `insert`, `hook`, `hijack`, `memset`, `nop`, `restore`); otherwise `READ`. Order matters: HOST, PROCESS, FS_WRITE, MUTATE, READ.

  `classify_gdb_command` takes the first token: verbs in `GDB_READ_VERBS` (`x`, `print`, `p`, `info`, `disassemble`, `bt`, `backtrace`, `frame`, `thread`, `ptype`, `list`, `display`, `whatis`, `info registers`, `info proc`, `info threads`, `info breakpoints`) → `READ`; `set`/`call`/`jump`/`until`/`step`/`next`/`continue`/`run`/`attach`/`detach`/`kill` → `PROCESS` or `MUTATE` per the same marker rules; `python`, `shell`, `source`, `dump`, `gef config` writes → `HOST`; anything else → `None`.

  `check`: `READ` always passes; `MUTATE` and `FS_WRITE` require `allow_mutation=True` **and** the matching capability in `granted`; `PROCESS` and `HOST` require the capability in `granted` (and `allow_mutation` for `PROCESS`). Otherwise raise `PolicyError` whose message names the classification and what would grant it.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_policy.py
import pytest
from gef_mcp.server import policy

def test_write_markers_are_classified_as_mutation():
    for name in ["patch", "memory write", "set-register", "mprotect", "call-syscall", "hijack-fd"]:
        assert policy.classify_gef_command(name) == policy.MUTATE, name

def test_process_host_and_fs_classes():
    assert policy.classify_gef_command("attach") == policy.PROCESS
    assert policy.classify_gef_command("kill-threads") == policy.PROCESS
    assert policy.classify_gef_command("v8", syntax="--load-v8-gdbinit") == policy.HOST
    assert policy.classify_gef_command("tmux-setup") == policy.HOST
    assert policy.classify_gef_command("dump-image", syntax="-o FILE") == policy.FS_WRITE

def test_plain_read_commands_stay_read():
    for name in ["heap chunks", "checksec", "vmmap", "registers", "xinfo", "kwalk rbtree"]:
        assert policy.classify_gef_command(name) == policy.READ, name

def test_gdb_verbs_allowlist_and_denial():
    assert policy.classify_gdb_command("x/16i $pc") == policy.READ
    assert policy.classify_gdb_command("info registers") == policy.READ
    assert policy.classify_gdb_command("python print(1)") == policy.HOST
    assert policy.classify_gdb_command("shell ls") == policy.HOST
    assert policy.classify_gdb_command("call foo()") == policy.MUTATE
    assert policy.classify_gdb_command("frobnicate") is None

def test_check_gates_by_capability_and_opt_in():
    policy.check(policy.READ, granted=frozenset({"read"}), allow_mutation=False)
    with pytest.raises(policy.PolicyError):
        policy.check(policy.MUTATE, granted=frozenset({"read"}), allow_mutation=True)
    policy.check(policy.MUTATE, granted=frozenset({"read", "mutate-target"}), allow_mutation=True)
    with pytest.raises(policy.PolicyError):
        policy.check(policy.MUTATE, granted=frozenset({"read", "mutate-target"}), allow_mutation=False)
    with pytest.raises(policy.PolicyError):
        policy.check(policy.HOST, granted=frozenset({"read", "mutate-target"}), allow_mutation=True)
    policy.check(policy.HOST, granted=frozenset({"read", "host"}), allow_mutation=True)

def test_audit_log_records_entries():
    log = policy.AuditLog()
    log.record("s1", "gef_run", {"command": "patch"}, "denied")
    assert log.entries() == [{"session": "s1", "tool": "gef_run",
                             "arguments": {"command": "patch"}, "outcome": "denied"}]
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `uv run pytest tests/test_policy.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'gef_mcp.server.policy'`

- [ ] **Step 3: Implement policy**

Match markers with `re.search` on `f"{name} {syntax} {doc}".lower()`, using word-boundary patterns for short markers (`set`, `call`, `run`, `kill`, `dump`, `save`, `start`) so `settings` or `runner` do not false-positive. `AuditLog` keeps an in-memory list and appends a dict per record. `check` raises `PolicyError(code=classification, message=…)` where the message names the capability and, for `MUTATE`/`FS_WRITE`, the `allow_mutation` flag.

- [ ] **Step 4: Run the test to verify it passes**

Run: `uv run pytest tests/test_policy.py -v`
Expected: PASS (6 tests)

- [ ] **Step 5: Commit**

```bash
git add src/gef_mcp/server/policy.py tests/test_policy.py
git commit -m "feat(server): command classification, capability gate and audit log"
```

---

### Task 11: Output shaping and response envelope

**Files:**
- Create: `src/gef_mcp/server/output.py`
- Create: `tests/test_output.py`

**Interfaces:**
- Produces: `DEFAULT_MAX_BYTES = 200_000`; `strip_ansi(text: str) -> str`; `cap(text: str, max_bytes: int = DEFAULT_MAX_BYTES) -> dict` returning `{"text": str, "truncated": bool, "bytes": int, "total_bytes": int}`; `paginate(items: list, offset: int = 0, limit: int = 50) -> dict` returning `{"items": list, "offset": int, "limit": int, "total": int, "has_more": bool}`; `envelope(*, state: dict, payload: dict, hints: list[str] | None = None, truncated: bool = False) -> dict` returning `{"session": state, "data": payload, "hints": hints or [], "truncated": truncated}`.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_output.py
from gef_mcp.server.output import cap, envelope, paginate, strip_ansi

def test_cap_marks_truncation_and_strips_ansi():
    text = "\x1b[31m" + ("a" * 500) + "\x1b[0m"
    out = cap(text, max_bytes=100)
    assert out["truncated"] is True
    assert out["bytes"] == 100 and out["total_bytes"] == 500
    assert out["text"] == "a" * 100
    assert "\x1b" not in out["text"]

def test_cap_leaves_small_output_untouched():
    out = cap("hello", max_bytes=100)
    assert out == {"text": "hello", "truncated": False, "bytes": 5, "total_bytes": 5}

def test_paginate_reports_window_and_more():
    page = paginate(list(range(10)), offset=5, limit=3)
    assert page == {"items": [5, 6, 7], "offset": 5, "limit": 3, "total": 10, "has_more": True}
    assert paginate(list(range(2)), offset=0, limit=5)["has_more"] is False

def test_envelope_shape():
    env = envelope(state={"mode": "userspace"}, payload={"output": "x"}, hints=["try xinfo"])
    assert env == {"session": {"mode": "userspace"}, "data": {"output": "x"},
                   "hints": ["try xinfo"], "truncated": False}

def test_strip_ansi_is_shared_with_agent_semantics():
    assert strip_ansi("\x1b[1mbold\x1b[0m") == "bold"
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `uv run pytest tests/test_output.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'gef_mcp.server.output'`

- [ ] **Step 3: Implement output shaping**

`cap` strips ANSI first, then encodes to UTF-8 and truncates on a byte boundary that does not split a character (decode with `errors="ignore"`). `bytes` is the returned length, `total_bytes` the pre-truncation length. `paginate` clamps `offset` to `[0, total]` and `limit` to `>= 1`.

- [ ] **Step 4: Run the test to verify it passes**

Run: `uv run pytest tests/test_output.py -v`
Expected: PASS (5 tests)

- [ ] **Step 5: Commit**

```bash
git add src/gef_mcp/server/output.py tests/test_output.py
git commit -m "feat(server): output caps, pagination and response envelope"
```

---

### Task 12: MCP tools and server wiring

**Files:**
- Create: `src/gef_mcp/server/tools/__init__.py`
- Create: `src/gef_mcp/server/tools/meta.py`
- Create: `src/gef_mcp/server/app.py`
- Create: `tests/test_tools.py`

**Interfaces:**
- Consumes: `SessionManager` (Task 8), `Catalog` (Task 9), `policy` (Task 10), `output` (Task 11).
- Produces: `class Tools` with `__init__(self, mgr: SessionManager, *, max_bytes: int = DEFAULT_MAX_BYTES, audit: AuditLog | None = None)` and methods:
  - `session_state(self, session: str | None = None) -> dict`
  - `search_commands(self, query: str, limit: int = 10, session: str | None = None) -> dict`
  - `command_detail(self, name: str, session: str | None = None) -> dict`
  - `gef_run(self, command: str, allow_mutation: bool = False, timeout: float | None = None, session: str | None = None) -> dict`
  - `gdb_run(self, command: str, allow_mutation: bool = False, session: str | None = None) -> dict`
  Each returns an `envelope(...)` dict. `Tools` caches one `Catalog` per session id, rebuilt when the agent's `introspect` entry count changes.
  - `app.py`: `INSTRUCTIONS: str`; `build_server(tools: Tools) -> Any` registering the five tools above with the `mcp` SDK's `FastMCP` (fall back to `mcp.server.lowlevel.Server` if the installed SDK lacks it); `main() -> None` running stdio transport.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_tools.py
import pytest
from gef_mcp.server.sessions import SessionManager
from gef_mcp.server.tools.meta import Tools
from tests.fake_agent import FakeAgent

ENTRIES = [
    {"name": "heap chunks", "aliases": ["chunks"], "category": "05-a. Heap - Glibc",
     "summary": "Show heap chunks.", "doc": "", "example": "", "note": "", "syntax": "",
     "schema": {"type": "object", "properties": {}},
     "preconditions": {"requires_running": True, "requires_kernel": False,
                       "requires_arch_set": False, "required_modes": [], "excluded_modes": [],
                       "required_archs": [], "excluded_archs": [], "modules": [], "timeout": None}},
]

def make_tools(responses=None, capabilities=frozenset({"read"})):
    agent = FakeAgent(responses=responses or {}, entries=ENTRIES,
                      state={"gdb_version": "17.1", "mode": "userspace", "arch": "x86_64",
                             "running": True, "kernel": False})
    agent.start()
    mgr = SessionManager(agent_path=None, capabilities=capabilities)
    session = mgr.attach_remote(agent.path, agent.token)
    return Tools(mgr), agent, session

def test_session_state_envelope():
    tools, agent, session = make_tools()
    env = tools.session_state()
    assert env["data"]["gdb_version"] == "17.1"
    assert env["session"]["mode"] == "userspace"
    assert env["hints"] == []
    agent.stop()

def test_search_commands_returns_ranked_entries_with_schema():
    tools, agent, session = make_tools()
    env = tools.search_commands("heap chunks")
    assert env["data"]["results"][0]["name"] == "heap chunks"
    assert "schema" in env["data"]["results"][0]
    agent.stop()

def test_command_detail_resolves_alias_and_reports_unknown():
    tools, agent, session = make_tools()
    assert tools.command_detail("chunks")["data"]["name"] == "heap chunks"
    unknown = tools.command_detail("nope")
    assert unknown["data"]["error"] == "unknown command"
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
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `uv run pytest tests/test_tools.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'gef_mcp.server.tools'`

- [ ] **Step 3: Implement the tools and the MCP app**

`FakeAgent` gains `entries` and `state` constructor arguments (defaulting to `[]` and a minimal state dict) so the tests above can drive `introspect` and `state`; update `tests/fake_agent.py` accordingly without breaking Task 6's tests.

`Tools` resolves the session via `mgr.get(session)`, reads `session.capabilities` for the policy gate, and fetches/refreshes the catalog from `client.request("introspect")`. For `gef_run` it looks up `catalog.get(command)` (falling back to the whole command string as the name when there is no entry), calls `policy.classify_gef_command(name=command, syntax=entry.syntax if entry else "", doc=entry.doc if entry else "")`, then `policy.check(classification, granted=session.capabilities, allow_mutation=allow_mutation)`, then `client.request("command", {"command": command, **({"timeout": timeout} if timeout else {})})`, then caps output and builds the envelope. Denials return an envelope whose `data` is `{"error": {"code": …, "message": …}}` rather than raising, so the model can read the reason; every non-read call is recorded in the audit log.

`INSTRUCTIONS` is a short block naming the five tools, the read-only default, and the rule "search before you run". `build_server` registers the five tools with names `gef_session_state`, `gef_search_commands`, `gef_command_detail`, `gef_run`, `gdb_run`.

- [ ] **Step 4: Run the test to verify it passes**

Run: `uv run pytest tests/test_tools.py -v`
Expected: PASS (7 tests)

- [ ] **Step 5: Commit**

```bash
git add src/gef_mcp/server/tools/__init__.py src/gef_mcp/server/tools/meta.py src/gef_mcp/server/app.py tests/fake_agent.py tests/test_tools.py
git commit -m "feat(server): meta tools, read-only default and MCP wiring"
```

---

### Task 13: End-to-end acceptance and isolation check

**Files:**
- Create: `tests/test_acceptance.py`
- Create: `README.md` (modify: add quickstart)

**Interfaces:**
- Consumes: everything above.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_acceptance.py
import hashlib, os
from pathlib import Path
import pytest
from gef_mcp.server.sessions import SessionManager
from gef_mcp.server.tools.meta import Tools

def digest(path: Path) -> str | None:
    if not path.exists(): return None
    if path.is_file(): return hashlib.sha256(path.read_bytes()).hexdigest()
    h = hashlib.sha256()
    for p in sorted(path.rglob("*")):
        if p.is_file(): h.update(str(p.relative_to(path)).encode()); h.update(p.read_bytes())
    return h.hexdigest()

@pytest.mark.integration
def test_owned_session_end_to_end_and_user_config_untouched(tmp_path):
    watched = [Path.home() / ".gdbinit", Path.home() / ".gef.rc", Path.home() / ".gef",
               Path("/tmp/gef")]
    before = {str(p): digest(p) for p in watched}

    mgr = SessionManager(home=tmp_path / "home", agent_path=Path("src/gef_mcp_agent.py").resolve())
    try:
        session = mgr.create_owned(program="/bin/true")
        tools = Tools(mgr)

        state = tools.session_state()
        assert state["data"]["gdb_version"]
        assert state["session"]["mode"] in {"userspace", "none", "unknown"}

        found = tools.search_commands("heap chunks", limit=5)
        assert any(r["name"] == "heap chunks" for r in found["data"]["results"])

        detail = tools.command_detail("heap chunks")
        assert detail["data"]["preconditions"]["requires_running"] is True

        out = tools.gef_run("gef help -n")
        assert out["data"]["ok"] is True and out["data"]["bytes"] > 0

        denied = tools.gef_run("patch")
        assert denied["data"]["error"]["code"] == "mutate-target"
    finally:
        mgr.close_all()

    after = {str(p): digest(p) for p in watched}
    assert before == after, "owned session touched the user's GEF configuration"
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `uv run pytest tests/test_acceptance.py -v -m integration`
Expected: FAIL — no such test module (or a real failure to fix)

- [ ] **Step 3: Add the acceptance test and a quickstart README section**

Add a `## Quickstart` section to `README.md`: install with `uv sync`, provision on first run, the MCP client config line launching the server in WSL (`wsl -e bash -lc "cd ~/gef-mcp && uv run gef-mcp"`), and how to attach to a human session (`source src/gef_mcp_agent.py` then `mcp-serve`, then hand the printed socket path and token to `attach_remote`).

- [ ] **Step 4: Run the full suite**

Run: `uv run pytest -v` then `uv run pytest -v -m integration`
Expected: all unit tests pass; integration tests pass (network needed on first run for the clone)

- [ ] **Step 5: Commit**

```bash
git add tests/test_acceptance.py README.md
git commit -m "test: end-to-end acceptance and user-config isolation check"
```

---

## Self-review notes

- **Spec coverage for this slice:** agent + protocol (Tasks 1–5), sessions and managed GEF isolation (Tasks 7–8), live catalog with state filtering (Tasks 3, 9), read-only default with capability gating and audit (Task 10), output caps and envelopes (Task 11), meta tools and instructions (Task 12), isolation and end-to-end acceptance (Task 13). Deliberately deferred to the next plans, per the spec's own deferrals: curated "when to use" entries and the ~45 curated 1:1 tools, task playbooks, teaching-error ranking and raw-GDB interception depth, per-category tool expansion, session memory, embeddings, and the kernel/QEMU profile specifics beyond attach-only.
- **Type consistency:** `build_catalog` entry keys (Task 3) are exactly the `CatalogEntry` fields (Task 9) and the fake-agent fixtures (Tasks 6, 12); `policy` constants are used unchanged in Task 12; `cap`'s return keys (`text`, `truncated`, `bytes`, `total_bytes`) are what Task 12's tests assert.
- **Known coupling to watch:** Task 8 extends Task 7's init-file writer (agent socket + token files). If Task 7 lands first, Task 8 must update it and keep Task 7's assertions green.
