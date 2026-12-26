# gef-mcp design

Date: 2026-12-25
Status: proposed, awaiting approval
Target: `bata24/gef` fork (507 commands), GDB 17.1, Python 3.14, WSL2

## Intent and why

Give an LLM agent the **whole GEF surface** — not just stock GDB verbs — so it can
drive a debug session the way an exploit developer does: context, heap, xrefs,
ROP, patterns, patching, and the fork's kernel / QEMU-system suite. Two session
modes are required: the MCP server owns GDB, or it attaches to a GDB a human
already has open.

The hard problem is **not** exposing GEF. It is that an agent with 507 commands
available still reaches for `x/` and `info proc mappings`, because it does not
know the GEF command exists or does not know when it applies. Discoverability is
a first-class design concern, not a documentation afterthought.

## Goals

- Full coverage of the installed GEF command surface, **generated from the live
  command registry** so it cannot drift from the installed fork.
- Both session modes: MCP-owned GDB, and attach to a human-run GDB.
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

## Anti-goals

These would make the project a failure even if it technically worked:

- An agent silently falling back to raw GDB because it did not know GEF had a
  better command.
- A tool list so large the model cannot choose (507 tools in context).
- Megabytes of colored text landing in the model's context.
- A bridge socket that lets any local process drive the debugger.
- An attached session that disrupts or corrupts the human's live GDB session.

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

## Architecture

```
OpenCode (Windows)
   │  stdio
   ▼
gef-mcp server  (Python, runs in WSL, one process)
   ├── session A ── unix socket ──▶ gdb + GEF + agent   (MCP spawned it)
   └── session B ── unix socket ──▶ gdb + GEF + agent   (human launched it)
```

### Components

- **`gef_mcp.agent`** — loaded inside GDB. Owns the socket, the request queue,
  the main-thread dispatcher, event emission, and the introspection surface
  (registry walk, parser→JSON Schema, decorator→preconditions, state snapshot).
- **`gef_mcp.server`** — MCP server. Session manager, catalog, adapters, policy,
  output shaping, discoverability layer.
- **`gef_mcp.catalog`** — builds and caches the catalog *per session* from the
  live registry; re-built when GEF reloads.
- **`gef_mcp.adapters`** — structured JSON adapters for the curated core, calling
  GEF internals directly.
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
  capabilities (`read`, `mutate`, `fs_write`, `process_control`), and a state
  machine (`no-target` → `stopped` ⇄ `running` → `exited`).
- **Events** are pushed from the agent and surfaced to the client: stop (with
  reason and location), resume, exit, new objfile, breakpoint hit, inferior
  created/removed, plus GEF-side events where useful.
- **Owned session**: the server spawns GDB with a generated init that loads GEF
  and the agent, suppresses GEF's automatic stop-context output, and points the
  agent at a private socket. One process per session.
- **Remote session**: the human runs a contributed GEF command (e.g.
  `gef mcp-serve`) or sources the agent in their own GDB — typically in tmux,
  next to `gef tmux-setup`. The server connects to that socket. Attaching must
  never take over the human's terminal: no output written to their tty beyond
  what GEF itself prints, no changes to their GEF settings beyond what the
  session explicitly declares, and a clean detach that leaves the session usable.

## Tool surface

Four tiers, deliberately small at the top:

1. **Meta tools** (always present): `gef_search_commands` (state-aware catalog
   search), `gef_command_detail`, `gef_session_state`, plus a generic
   `gef_run` for any GEF command by name with generated schema.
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

Five classes: `read`, `mutate-target` (memory/ register writes, patch, mprotect,
call-syscall), `fs-write` (dump-image, heap dump-image, saveo, proc-dump,
highmem-dump, vmlinux-to-elf-apply), `process-control` (run, attach, detach,
kill, kill-threads), `host` (anything touching the host: shell escapes,
tmux-setup, module loads).

- Default capability is `read`. Mutations require a per-call opt-in argument;
  `process-control` and `host` require a session-level capability.
- File writes are confined to a declared output directory.
- No arbitrary shell execution.
- Every non-read call is appended to an audit log with session, tool, arguments
  and outcome.
- Bridge authentication as described above; refuse to serve without a token.

## Kernel / QEMU-system specifics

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
- Packaging (uv/pip), the WSL launch line, and MCP client configuration.
- Test strategy: golden tests against a small sample binary, a fake-agent
  harness for protocol and policy tests, and a kernel-session smoke test.
- User-facing docs.

## Success criteria

- **Retrieval**: on a curated set of ~30 natural-language intents, the catalog
  search puts the right command in the top 3 at least 90% of the time.
- **Reach**: in an end-to-end run against a sample target, the agent uses GEF
  commands for recon, memory, heap and ROP without being told their names.
- **Safety**: zero mutating calls succeed without an explicit opt-in, in tests.
- **Sessions**: both owned and remote-attach sessions work, and detaching from a
  remote session leaves the human's GDB usable and unmodified.
- **Budget**: every tool respects its default cap and paginates.
- **Kernel**: a QEMU-system/kgdb session can run `gef_kernel_recon` and
  `gef_address_translate` end to end.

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
- GEF banner: `Loaded 507 commands (+130 aliases) for GDB 17.1 using Python
  engine 3.14`.
