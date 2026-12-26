# gef-mcp design

Date: 2026-12-25
Status: proposed, awaiting approval
Target: `bata24/gef` fork (507 commands), GDB 17.1, Python 3.14, WSL2

## Intent and why

Give an LLM agent the **whole GEF surface** — not just stock GDB verbs — so it can
drive a debug session the way an exploit developer does: context, heap, xrefs,
ROP, patterns, patching, and the fork's kernel / QEMU-system suite. Two session
modes are required: the MCP server owns GDB, or it attaches to a GDB a human
already has open. Owned sessions run against a **managed GEF instance** that the
MCP provisions itself from `github.com/bata24/gef`, so nothing about the user's
own GEF installation or configuration is read, written or disturbed.

The hard problem is **not** exposing GEF. It is that an agent with 507 commands
available still reaches for `x/` and `info proc mappings`, because it does not
know the GEF command exists or does not know when it applies. Discoverability is
a first-class design concern, not a documentation afterthought.

## Goals

- Full coverage of the installed GEF command surface, **generated from the live
  command registry** so it cannot drift from the running fork.
- Both session modes: MCP-owned GDB, and attach to a human-run GDB.
- A self-provisioned, pinned GEF instance for owned sessions, fully isolated from
  the user's configuration.
- Structured JSON for a curated core; clean, ANSI-free text for the long tail.
- A discoverability layer that measurably gets the agent to the right command.
- Kernel / QEMU-system / kgdb targets as first-class citizens.
- Safe by default: read-only unless a call explicitly opts into mutation.
- Token-aware output: bounded, paginated, summary-first.

## Non-goals

- Reimplementing GEF logic. GEF remains the source of truth; gef-mcp routes to it.
- A general-purpose GDB MCP for setups without GEF. (Stock GDB still works as an
  escape hatch, but GEF is the point.)
- Network-exposed debugging. The bridge is local-only.
- A GUI, or any replacement for GEF's own terminal experience.
- Managing or upgrading the user's own GEF installation.

## Anti-goals

These would make the project a failure even if it technically worked:

- An agent silently falling back to raw GDB because it did not know GEF had a
  better command.
- A tool list so large the model cannot choose (507 tools in context).
- Megabytes of colored text landing in the model's context.
- A bridge socket that lets any local process drive the debugger.
- An attached session that disrupts or corrupts the human's live GDB session.
- Any owned session that reads or writes the user's `~/.gdbinit`, `~/.gef.rc`,
  `~/.gef/` or `/tmp/gef`.

## Constraints (verified during design)

Evidence for each is in the appendix.

1. **The fork has 507 commands in 50 categories**, ~140 of them the
   QEMU-system/KGDB kernel suite, ~100 heap allocators, 23 memory-patch commands.
   130 aliases are registered alongside.
2. **Every command carries a class-level `argparse` parser** (506 expose it as
   `_syntax_`), so per-command argument schemas are generated, not hand-written.
   261 commands carry an `_example_`; `_note_`, `_aliases_`, `_category_`,
   `_repeat_` are also present.
3. **Preconditions are machine-readable.** Each command's `do_invoke` records its
   decorators in `gef_decorators`: `only_if_gdb_running` (348),
   `exclude_specific_gdb_mode` (182), `only_if_specific_arch` (166),
   `only_if_specific_gdb_mode` (127), `require_arch_set` (107),
   `exclude_specific_arch` (81), `only_if_in_kernel_or_kpti_disabled` (74),
   `only_if_in_kernel` (17), `only_if_kvm_disabled` (10), `only_if_smp_disabled`
   (1), `only_if_gdb_target_local` (1), plus module loaders (capstone 10, unicorn
   7, ropper 1, keystone 1) and a declared `timeout`.
4. **Output capture works** via `gdb.execute(cmd, to_string=True)`, including
   output GEF emits through Python `print`. ANSI is present even on paths that
   pass `skip_color=True`, so stripping is mandatory; `gef config
   gef.disable_color True` reduces but does not remove it.
5. **`gdb.post_event` from a background thread runs both at the prompt and while
   the main thread is blocked in a synchronous `run`/`continue`** (verified: two
   events fired at t=1.0s and t=2.0s inside a 5s run). The bridge never goes deaf.
6. **While the target runs in all-stop mode, target-dependent calls fail
   cleanly**: `Selected thread is running`, `No frame is currently selected`,
   `Cannot access memory at address …`. The bridge can report state and queue
   work, but cannot inspect the target until a stop.
7. **Cancellation works**: `os.kill(os.getpid(), SIGINT)` from a bridge thread
   interrupted a blocking `run 30` in ~50 ms and returned control.
8. **GEF prints a full context pane on every stop.** The bridge must never scrape
   that; it builds its own context from GEF internals.
9. **Two GEF copies drift**: `~/.gef/gef.py` (loaded by `.gdbinit`) and
   `~/gef/gef.py` (dev checkout). Same 507 command names, different content.
   Nothing may be generated from disk or from a cached catalog.
10. The MCP client runs on Windows; GDB and targets live in WSL2.
11. **GEF's user-level state is small and redirectable.** Its settings file is
    `GEF_RC = os.path.abspath(os.path.expanduser(os.getenv("GEF_RC") or "~/.gef.rc"))`
    (line 199), so the environment variable redirects it. Its temp dir is
    `GEF_TEMP_DIR = os.path.join(tempfile.gettempdir(), "gef")` (line 200),
    created by `Gef.main()` with mode `0o777` and fatal if unwritable — `TMPDIR`
    redirects it. There are no other home-anchored paths in `gef.py`.
12. **Optional dependencies live in a venv next to `gef.py`.**
    `GefUtil.which_python()` prefers `<dir of gef.py>/venv-gef/bin/python`, and
    `Gef.fix_venv()` inserts that environment's site-packages into `sys.path` —
    but only when the venv's Python minor version matches GDB's embedded Python,
    otherwise it warns and skips. Guarded optional packages: capstone, unicorn,
    keystone-engine, ropper, angr.
13. **The fork's installers are off-limits.** `install-uv.sh`, `install-no-uv.sh`
    and `install-minimal.sh` all write to `${HOME}/.gdbinit`, and two of them
    install system packages with apt. Provisioning does the equivalent work itself.
14. **The automatic context pane is switchable.** `context.enable` is a real
    setting (read via `Config.get("context.enable")`), and
    `ContextManager.stop_handler_suspended` plus
    `EventHandler.should_show_stop_context(event)` gate the stop handler.
15. **Some GEF commands reach outside the debugger.** `v8 --load-v8-gdbinit`
    downloads an external gdbinit from the Internet and loads its commands; at
    least one command runs a shell (`os.environ.get("SHELL")`,
    `subprocess.run(..., shell=True)`).
16. **The pager is not a problem for captured output.** GEF passes
    `less=self.from_tty` to `gef_print`, and `from_tty` is false under
    `gdb.execute(..., to_string=True)`, so a remote session's pager setting never
    needs to be touched.
17. **GEF itself is not modified.** The agent is a standalone Python module
    loaded with GDB's `source`; it registers plain `gdb.Command` entries and
    never edits `gef.py`, never adds a GEF subcommand and never changes GEF
    settings on a human's session. This rules out any design that needs a new
    `gef …` subcommand — including a yield or handshake command.

## Approaches considered

**1. Agent inside GDB + thin MCP front-end — picked.**
A Python module loaded in GDB runs a local server and marshals work onto GDB's
main thread. The MCP server connects to one or more agents; each connection is a
session. Owned and remote-attach share one code path; only "who launched GDB"
differs. Structured data comes from GEF internals. GDB events can be pushed.
Cost: an in-gdb module coupled to this fork, threading care, and a socket that
needs real authentication.

**2. Agent *is* the MCP server (single process).** Simplest owned mode, but one
GDB per MCP connection, no multiplexing, the MCP dies with GDB, and remote-attach
needs a socket agent anyway — so two paths for one product.

**3. Hybrid GDB/MI + agent.** MI gives clean async execution and
`-exec-interrupt`, which is attractive for serial/kgdb targets. Rejected because
it creates two sources of truth for target state, and remote-attach to a live
human session needs the agent alone regardless. The agent can reach the same
outcomes with GDB's own async/non-stop mode (the fork already handles non-stop).

**4. Pure pty text scraping** (what most existing GDB MCPs do). Ruled out: no
structured data, and it breaks on GEF's pagers, `redirect=` FIFOs and
`gef tmux-setup` panes.

**5. Reuse the user's GEF for owned sessions.** Simplest to build and what a
naive implementation would do — but it inherits their `.gdbinit`, their
`~/.gef.rc` settings, their dependency venv and their `/tmp/gef`, and any GEF
reload or settings change on their side silently changes the agent's behaviour.
Rejected: isolation is a requirement, not a convenience.

## Architecture

```
OpenCode (Windows)
   │  stdio
   ▼
gef-mcp server  (Python, runs in WSL, one process)
   ├── session A ── unix socket ──▶ gdb + managed GEF + agent   (MCP spawned it)
   └── session B ── unix socket ──▶ gdb + user's GEF  + agent   (human launched it)
```

### Components

- **`gef_mcp.agent`** — loaded inside GDB. Owns the socket, the request queue,
  the main-thread dispatcher, event emission, and the introspection surface
  (registry walk, parser→JSON Schema, decorator→preconditions, state snapshot).
  It **registers itself at runtime** as plain GDB commands (`mcp-serve`) and
  never patches `gef.py` or adds a GEF subcommand (constraint 17), so there is no
  fork patch to carry against a drifting upstream.
- **`gef_mcp.server`** — MCP server. Session manager, catalog, adapters, policy,
  output shaping, discoverability layer.
- **`gef_mcp.provision`** — bootstraps and pins the managed GEF instance (clone,
  dependency venv, generated init, lockfile). Never touches the user's GEF.
- **`gef_mcp.catalog`** — builds and caches the catalog *per session* from the
  live registry; re-built when GEF reloads.
- **`gef_mcp.adapters`** — structured JSON adapters for the curated core, calling
  GEF internals directly, degrading to text capture when an internal is absent.
  Degradation is required, not exceptional: a remote session may run a different
  revision, so a missing internal falls back to captured text and the response
  envelope says so (`output_kind: "text-fallback"` plus the reason) instead of
  failing.
- **`gef_mcp.policy`** — mutation classification, opt-in enforcement, audit log.

### Transport and authentication

UNIX domain socket, mode `0600`, plus a token file read by both ends. No TCP by
default; a loopback-TCP mode exists for cross-host use and is off unless
explicitly enabled. A listening debugger is a local code-execution surface, so:
refuse connections without a valid token, never bind a world-reachable address,
and log every connection.

### In-GDB execution model

- A socket thread accepts requests and hands each to the main thread via
  `gdb.post_event`; results return through a future. All GDB and GEF calls happen
  on the main thread — never from the socket thread.
- **Long-running commands** (`continue`, `attach`, kernel traces) block the main
  thread but not the bridge (constraint 5). Requests arriving meanwhile are
  either answered from state ("target is running") or queued; target-dependent
  work is rejected with a clear, actionable error rather than hanging
  (constraint 6).
- **Execution-control tools do not block the MCP call.** `run`, `continue`,
  `attach` and long traces return immediately with an operation handle and the
  session's `running` state. `wait_for_stop(handle, timeout)` blocks up to a
  bounded timeout and returns the stop event (reason, location, signal), and
  `interrupt` cancels. Stops that happen while the model is idle are buffered in
  an event queue exposed as a resource and, where the client supports it, pushed
  as MCP notifications. This keeps a multi-minute kernel trace from tripping a
  client tool-call timeout.
- **Cancellation**: a `cancel` request makes the bridge thread send `SIGINT` to
  the GDB process (constraint 7). Verified to interrupt a blocking run in ~50 ms.
- **Timeouts**: default per-command timeout derived from GEF's own `timeout`
  decorator when present, otherwise a session default (longer for serial/kgdb
  profiles). On timeout the command is cancelled and the response says so.
- **Async execution**: for targets where it matters, use GDB's async/non-stop
  mode so a run does not block the main thread at all; the fork already handles
  non-stop. Whether to enable it per profile is a builder decision.

### Session model

- A session has: id, kind (`owned` | `remote`), target profile
  (`userspace` | `qemu-user` | `qemu-system` | `kgdb` | `core` | `none`),
  capabilities (`read`, `mutate`, `fs_write`, `process_control`, `host`), and a
  state machine (`no-target` → `stopped` ⇄ `running` → `exited`).
- **Events** are pushed from the agent and surfaced to the client: stop (with
  reason and location), resume, exit, new objfile, breakpoint hit, inferior
  created/removed, plus GEF-side events where useful.
- **Owned session**: the server spawns GDB against the **managed GEF instance**
  with `gdb -nx` plus a generated init, a redirected `GEF_RC` and a private
  `TMPDIR`, and points the agent at a private socket. One process per session.
  See *Managed GEF instance and isolation*.
- **Remote session**: the human loads the agent into their own GDB —
  `source <path>/gef_mcp_agent.py`, then `mcp-serve` — typically in tmux, next to
  `gef tmux-setup`. No GEF change is involved (constraint 17). The server
  connects to that socket. Agent-initiated commands capture their output, so
  nothing is written to the human's tty beyond what GEF itself prints; no GEF
  settings are changed, and a clean detach leaves the session usable.
- **Discovery is explicit, never scanned.** The human runs `mcp-serve`, which
  prints a socket path and a one-time token; both are handed to the session. The
  server never scans for listening agents and never auto-attaches.
- **Session selection.** Every tool takes an optional `session` argument, and the
  server keeps a current-session pointer (set on creation, changed by
  `gef_session_use`), so a single-session client never has to pass one.
- **Lifecycle.** Owned GDB processes are terminated with the server; there is no
  re-adoption of an owned session across a server or client restart in v1, and
  startup sweeps stale sockets and lockfiles. Remote sessions belong to the
  human and survive anything the server does.

## Managed GEF instance and isolation

The MCP provisions and uses **its own GEF**, cloned from
`https://github.com/bata24/gef`, so it never loads, reads or writes the user's
GEF configuration. The user's `~/.gdbinit`, `~/.gef.rc`, `~/.gef/` and
`/tmp/gef` are untouched. For owned sessions the managed clone at the pinned
commit is authoritative: neither `~/.gef/gef.py` nor the `~/gef` dev checkout is
ever loaded.

### Layout

- Managed home: `${GEF_MCP_HOME}`, default
  `${XDG_DATA_HOME:-~/.local/share}/gef-mcp`.
- `gef/` — clone of the fork, **pinned to a commit** recorded in `gef.lock`
  (repo URL, commit SHA, fetch time, dependency versions).
- `gef/venv-gef/` — dependency venv next to `gef.py`, created with a Python whose
  minor version matches GDB's embedded Python (constraint 12), holding capstone,
  unicorn, keystone-engine and ropper. angr is opt-in because of its size.
- `init/<session>.gdb` — generated init: `sys.path` insert, `from gef import *`,
  `Gef.main()`, agent load, session settings.
- `rc/<session>.gef.rc` — this instance's GEF settings, never the user's.
- `tmp/<session>/` — private `TMPDIR` (mode `0700`) so `GEF_TEMP_DIR` resolves
  to `tmp/<session>/gef` instead of the shared `/tmp/gef`. This also removes the
  no-sticky-bit symlink risk GEF itself comments on.

### Owned session launch

`gdb -nx -q -x init/<session>.gdb`, with `GEF_RC`, `TMPDIR` and `NO_COLOR` set on
the child process. `-nx` skips every gdbinit, including the user's. Settings
applied to *our* instance only: `gef.disable_color True`,
`gef.always_no_pager True`, `context.enable False` (constraint 14). Nothing is
written outside the managed home.

### Update policy

No auto-update. The pinned commit is what runs. `gef_mcp_update_gef` fetches,
reports the commit range and the command-surface delta (commands added, removed
or changed since the pin), and moves the pin only on an explicit call. A
`gef.lock` mismatch is reported in `gef_session_state`, never silently repaired.
Offline bootstrap fails with a clear message and can be pointed at a local
mirror or an existing clone.

### Remote sessions are different on purpose

Attaching to a human's GDB uses **their** GEF, their `GEF_RC` and their settings,
and changes none of them (constraint 16 means we do not even need to touch their
pager). The catalog is built from that live registry, so a different fork
revision is fine; adapters degrade to text capture when an internal they expect
is absent. `gef_session_state` reports which GEF each session actually runs (path,
commit if discoverable, GDB version, Python version, rc path, temp dir), so no
result is ambiguous about its source.

### Never done

The fork's `install-*.sh` scripts are never executed (constraint 13). GEF
commands that fetch from the network or run a shell are policy-gated
(constraint 15), not merely documented.

## Interference policy for human-owned sessions

Free interleaving: the agent may act on a human-owned GDB at any time.

- The agent may run commands while the human is typing, or while a command the
  human started is still in flight. Requests are marshalled onto GDB's main
  thread through `gdb.post_event`, which the event loop services both at the
  prompt and during a blocking run (constraint 5).
- The agent may cancel an in-flight operation by signalling the GDB process with
  `SIGINT` (constraint 7). On a human-owned session this interrupts whatever the
  human was doing and makes GEF print a full context pane to their terminal.
  That is accepted behaviour, not a defect.
- There is no yield or handshake command, because GEF cannot be modified to add
  one (constraint 17). The agent cannot ask for the keyboard, and does not try.
- Agent-initiated commands capture their own output, so the agent writes nothing
  to the human's terminal; GEF's own output — context panes, warnings, stop
  messages — still appears there.
- Interleaving is not permission. Mutating calls still need their per-call
  opt-in, and `process-control` and `host` still need a session-level capability
  granted out-of-band.
- Because there is no interlock, every response envelope reports what the agent
  did to the session — an operation it cancelled, a command the human had in
  flight — so the model can account for it rather than silently disturbing the
  session.

## Tool surface

Four tiers, deliberately small at the top:

1. **Meta tools** (always present): `gef_search_commands` (state-aware catalog
   search), `gef_command_detail`, `gef_session_state`, `gef_mcp_update_gef`, plus
   a generic `gef_run` for any GEF command by name with generated schema.
2. **Curated 1:1 tools (~45)** with generated schemas and structured JSON:
   - *Target/session*: status, context snapshot, threads, backtrace, checksec,
     vmmap, proc-info, pid, xinfo, pageinfo.
   - *Execution control*: run, continue, step/next/nexti/stepi, finish, until,
     interrupt, wait-for-stop, break (address/symbol/rva), breakpoint list.
   - *Registers/memory*: registers, memory read, memory write (mutating),
     dereference, hexdump, memory search, scan-section, register set (mutating).
   - *Code*: disassemble, symbols, got/plt, xrefs, dwarf/exception helpers.
   - *Heap*: chunks, bins, arenas, top, chunk-at, allocator detect.
   - *Exploit helpers*: pattern create/search, canary, format-string-helper, ROP
     gadgets, onegadget, srop-hint, ret2dl-hint, asm.
   - *Syscall/tracing*: syscall-args, syscall-search, exec-until family,
     entry-break, main-break, call-trace.
   - *Kernel/QEMU*: kversion, ktask, kvmmap, ksyms, kmod, kdmesg, pagewalk,
     slab-dump, ksyscalls, qemu-device-info, memory-region dump, `monitor`
     passthrough (gated).
   The exact membership is a builder call within these groups.
3. **Task playbooks (~9)** — composite tools named the way a model thinks:
   `gef_recon`, `gef_context_snapshot`, `gef_heap_state`, `gef_memory_triage`,
   `gef_find_gadgets`, `gef_crash_triage`, `gef_trace_syscalls`,
   `gef_kernel_recon`, `gef_address_translate`. The model picks a *task*; the
   server picks the commands. This is the strongest single fix for "the agent
   won't call the appropriate command".
4. **Raw GDB escape hatch** (`gdb_run`) with interception (below).

**MCP resources**: `gef://catalog`, `gef://catalog/<category>`,
`gef://command/<name>`, `gef://session/<id>/state`, `gef://session/<id>/context`.

## Discoverability layer

### Always-in-context briefing

The server's MCP `instructions` block: ~25 commands grouped by task, the
read-only default, and one rule — *search before you run*. Most clients inject
this into the system prompt, so baseline awareness costs nothing per call.

### Live catalog

Built per session from `GEF_COMMAND_INSTANCES`, never from disk (constraint 9).
Each entry carries:

- name, aliases, category
- summary (from `__doc__`)
- **when to use** — curated for ~80 commands that matter in exploit and kernel
  work; auto-derived from name tokens, docstring, example and category for the
  rest
- generated JSON Schema from the command's `argparse` parser, including
  subparser trees
- example invocations (from `_example_`), caveats (from `_note_`)
- **preconditions** decoded from `gef_decorators` (constraint 3): needs running
  target, required/excluded GDB mode, required/excluded arch, kernel context,
  KVM/SMP constraints, local-target requirement, module dependencies, declared
  timeout
- mutation class and output kind (`json` | `text`)

### State-aware search

`gef_search_commands(query)` ranks by keyword, a synonym map, category and
curated-intent boost, then **filters by the live session state** — GDB mode,
arch, kernel context, whether a target is running, loaded modules. In a kgdb
session the `06-*` family surfaces; before the target runs, heap commands are
suppressed. It returns ranked entries with schema and example, not just names.

### Response envelopes carry next-step hints

Every tool response ends with a small envelope: current session state plus 2–3
suggested next commands derived from what just happened (after a stop: context
snapshot, `xinfo` on the faulting address, heap state if a heap symbol is in
play). This is what turns "the agent didn't know" into "the agent was told".

### Teaching errors

- Precondition failure → which precondition blocked it, decoded from the
  decorators, plus 2–3 ranked alternatives that *are* valid in this state.
- Unknown command → did-you-mean over the catalog.
- Bad arguments → the generated usage plus the command's own example.
- Target running → say so, and offer `wait_for_stop` or `interrupt`.

### Raw-GDB interception

The model knows stock GDB well and will reach for `x/`, `info proc mappings`,
`info registers`, `p`, `disassemble`. The server maps those to the GEF
equivalent, runs the GEF command, and states what it substituted. Auto-substitute
rather than warn — a warning the model can ignore changes nothing.

### Deferred

Per-category tool expansion via `tools/list_changed`; session memory of which
commands worked; embedding-based search.

## Output shaping and token budget

- Curated core returns JSON from GEF internals (adapters), not scraped text.
- Long tail returns captured text: ANSI stripped, trailing whitespace trimmed,
  optionally table-parsed into rows.
- Every tool has a default byte/line cap, pagination (`offset`/`limit` or a
  cursor), and a `raw` escape for uncapped output. Large results are
  summary-first: counts and headers before full dumps.
- The bridge never returns GEF's stop-context pane (constraint 8); context is
  built from internals with stable field names and deterministic ordering.
- Target-controlled strings (symbol names, strings in memory, command output)
  are data, marked as such, and never interpolated into instructions.

## Safety and policy

Five classes: `read`, `mutate-target` (memory/register writes, patch, mprotect,
call-syscall), `fs-write` (dump-image, heap dump-image, saveo, proc-dump,
highmem-dump, vmlinux-to-elf-apply), `process-control` (run, attach, detach,
kill, kill-threads), `host` (shell escapes, network fetches such as
`v8 --load-v8-gdbinit`, module loads, tmux-setup).

- Default capability is `read`. Mutations require a per-call opt-in argument;
  `process-control` and `host` require a session-level capability.
- **Capabilities are granted out-of-band, never by the model.** They come from
  server configuration at startup (CLI/env) and, for remote sessions, from the
  handshake the human performs when running `mcp-serve`. No tool raises a
  capability; a call that needs one it lacks fails with a teaching error naming
  what would grant it. This is what keeps "zero mutating calls without explicit
  opt-in" testable.
- **Classification is rule-based with curated overrides, not 507 hand-written
  entries.** A command is `mutate-target` when its name, syntax or docstring
  matches write markers (patch, write, set, mprotect, mmap, munmap, call,
  insert, hook, hijack, kill …); `fs-write` when it takes an output path;
  `host` when it shells out, fetches from the network or loads modules;
  `process-control` when it starts, attaches to, detaches from or kills a target.
  Everything else defaults to `read`. A curated override table pins the
  known-dangerous commands explicitly, and the classifier's verdict for every
  command is exposed in the catalog so it can be audited.
- **Debugger session state is not mutation.** Setting and deleting breakpoints,
  selecting a frame or thread, reading GEF config and resetting GEF caches are
  treated as read, because gating them would break every playbook. Adapters that
  change frame or thread selection restore it before returning.
- **`gdb_run` is an allowlist, not a denylist.** Permitted by default are read
  and inspection verbs (`x`, `print`, `info`, `disassemble`, `bt`, `frame`,
  `thread`, `ptype`, `list`, `display`, `whatis` …) plus the GEF interception
  mapping. Denied by default and reachable only with the matching capability:
  `python`, `shell`, `source`, `gef config` writes, `call`, `attach`, `detach`,
  `kill`, `dump`, target-affecting `set`, and GEF commands that shell out to
  external tools (`objdump`, `nm`, `ropper`, `angr`). The interceptor classifies
  by command verb and first argument rather than parsing arbitrary command lines;
  an unrecognised verb is denied with a teaching error that names the GEF
  equivalent when one exists.
- **Artifacts land in a declared output directory** — server config, default
  `${GEF_MCP_HOME}/artifacts`, overridable per call only within that root. Paths
  are WSL paths, which is sufficient because the server and the agent both run in
  WSL; pointing the root at a `/mnt/c/...` path is the supported way to make dumps
  visible to the Windows-side client, and no path translation is implemented.
- File writes are confined to a declared output directory.
- No arbitrary shell execution; GEF commands that fetch from the network or run
  a shell are classified `host` (constraint 15).
- Every non-read call is appended to an audit log with session, tool, arguments
  and outcome.
- Bridge authentication as described above; refuse to serve without a token.
- Isolation is a safety property, not a convenience: owned sessions never read
  or write the user's `~/.gdbinit`, `~/.gef.rc`, `~/.gef/` or `/tmp/gef`.
- Cancellation on a human-owned session is permitted and process-wide: it can
  interrupt the human's own command. See *Interference policy for human-owned
  sessions*.

## Kernel / QEMU-system specifics

- **Attach-only: the MCP does not boot or orchestrate QEMU.** The human boots
  QEMU with a gdbstub, or runs kgdb over serial, exactly as they do today; an
  owned session attaches with `target remote` (or connects to the existing stub)
  and the full `06-*` suite becomes available. Booting, kernel cmdline
  selection, console wiring and teardown are out of scope. The session layer
  keeps a seam for it — a target-launch step that is a no-op today — so
  orchestration could be added later without reshaping the tools.

- **Target profile detection** from GEF's own mode helpers (userspace,
  qemu-user, qemu-system, kgdb, vmware, wine) plus arch and kernel context; the
  profile gates catalog filtering and sets default timeouts.
- **Slow targets**: serial/kgdb sessions get longer defaults, progress reporting
  for long traces, and reliable cancellation.
- **Monitor passthrough**: a gated tool wrapping GDB's `monitor` for QEMU stubs,
  classified as `host`-adjacent and opt-in.
- **Physical/virtual translation**: `v2p`/`p2v`/`pagewalk`/`pageinfo` exposed as
  one playbook that knows which mode it is in.
- **Large dumps** (memory regions, heap images, slab dumps) are paginated and
  summary-first by default.

## What's left to the builder

- Exact tool names, descriptions and the final curated-core membership.
- Adapter implementations and which internals each one calls.
- Playbook internals and their composition.
- Wire protocol framing and the event schema.
- Managed-home layout details, `gef.lock` format, dependency pinning, and the
  bootstrap UX (first-run provisioning, offline behaviour, repair).
- Packaging (uv/pip), the WSL launch line, and MCP client configuration.
- Test strategy: golden tests against a small sample binary, a fake-agent
  harness for protocol and policy tests, an isolation test that snapshots the
  user's GEF paths around a session, and a kernel-session smoke test.
- How the agent is installed and loaded into a human's GDB (path, the `source`
  line, packaging).
- User-facing docs.

## Success criteria

- **Retrieval**: on a curated set of ~30 natural-language intents, the catalog
  search puts the right command in the top 3 at least 90% of the time.
- **Reach**: in an end-to-end run against a sample target, the agent uses GEF
  commands for recon, memory, heap and ROP without being told their names.
- **Safety**: zero mutating calls succeed without an explicit opt-in, in tests.
- **Sessions**: both owned and remote-attach sessions work, and detaching from a
  remote session leaves the human's GDB usable and unmodified.
- **Isolation**: an owned session leaves the user's `~/.gdbinit`, `~/.gef.rc`,
  `~/.gef/` and `/tmp/gef` byte-identical, and runs GEF from the managed clone at
  the pinned commit.
- **Budget**: every tool respects its default cap and paginates.
- **Kernel**: an owned session attached to a QEMU-system gdbstub or a kgdb
  target can run `gef_kernel_recon` and `gef_address_translate` end to end,
  without the MCP booting anything.

## Appendix — verification performed

- Registry walk on the running GEF: 507 commands, 50 categories, all with a
  class-level parser, 261 with `_example_`; decorator counts as listed in
  constraint 3; `_note_` and `_aliases_` present.
- `gdb.execute("gef help -n", to_string=True)` returned 56 KB with ANSI present;
  after `gef config gef.disable_color True`, `gef config` returned 6 KB with no
  ANSI. Capture of GEF's Python-`print` output confirmed.
- Interactive GDB session: a daemon thread posting via `gdb.post_event` fired
  while GDB sat at the prompt, and two events fired at t=1.0s and t=2.0s during a
  blocking `run 5` (run ended at 5.09s).
- During that run, a posted callback attempting `info registers`, frame
  selection and memory read failed with `Selected thread is running`, `No frame
  is currently selected`, `Cannot access memory at address 0x400000`.
- A daemon thread sending `SIGINT` to the GDB process at t=2.0s interrupted a
  blocking `run 30`; the run returned at 2.05s with the inferior stopped on
  `SIGINT`, and GEF printed its full context pane.
- Isolation levers read from source: `GEF_RC` honours the `GEF_RC` environment
  variable (line 199); `GEF_TEMP_DIR` is `tempfile.gettempdir()/gef` (line 200),
  created `0o777` by `Gef.main()` and fatal if unwritable; no other
  home-anchored paths exist in `gef.py` (all `expanduser` uses are
  command-argument paths).
- `GefUtil.which_python()` prefers `<gef dir>/venv-gef/bin/python`;
  `Gef.fix_venv()` inserts that environment's site-packages only when the venv's
  Python minor version matches GDB's embedded Python, else it warns and skips.
  Guarded optional packages: capstone, unicorn, keystone-engine, ropper, angr.
- `install-uv.sh`, `install-no-uv.sh` and `install-minimal.sh` all define
  `GDBINIT="${HOME}/.gdbinit"`; the first two install system packages with apt.
- `context.enable` is read via `Config.get("context.enable")`;
  `ContextManager.stop_handler_suspended` and
  `EventHandler.should_show_stop_context(event)` gate the stop handler.
- `v8 --load-v8-gdbinit` downloads an external gdbinit from the Internet and
  loads its commands; a shell-executing command exists
  (`os.environ.get("SHELL")`, `subprocess.run(..., shell=True)`).
- GEF banner: `Loaded 507 commands (+130 aliases) for GDB 17.1 using Python
  engine 3.14`.
