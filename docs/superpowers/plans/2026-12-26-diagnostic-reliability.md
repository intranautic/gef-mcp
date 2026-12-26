# Diagnostic Reliability and Privacy Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make doctor results evidence-based and machine-readable, make persistent history opt-in and privacy-preserving, and export only previewed, sanitized, bounded support data.

**Architecture:** Keep the existing CLI, standard-library server modules, and JSONL/ZIP formats. Add strict structured configuration inspection and schema-versioned JSON output to doctor; make trace construction explicitly opt-in with bounded retention; build archives from a shared preview/selection policy and atomically verify them before replacement.

**Tech Stack:** Python 3.14+, standard library, pytest, existing official MCP SDK.

**Spec:** `docs/superpowers/specs/2026-12-26-diagnostic-reliability-design.md`

## Global Constraints

- Do not alter debugger commands, access grants, or transports.
- PASS requires success; WARN is nonblocking; FAIL is required failure; SKIP is deliberate omission; UNKNOWN is insufficient evidence.
- Persistent history defaults off; when enabled, retain at most seven days and 50 MiB.
- Never persist arguments, raw errors, paths, output, or arbitrary metadata in new history.
- Never automatically delete legacy history.
- Support export defaults to sanitized diagnostics; traces require explicit selection.
- Refuse oversized archives and preserve the previous archive if generation or verification fails.
- Do not print client configuration contents or modify client configuration during diagnosis.

## Review Focus

- Concurrent servers pruning or writing the same history must not remove active files or exceed retention silently — test concurrent Trace instances and ensure only closed recognized traces are pruned.
- Symlinked files, malformed JSONL, and path traversal candidates must not escape the history root or become archive members — test with hostile path and malformed entries.
- Filesystem permission errors and low disk space must result in explicit diagnostic/recording failure, not a false PASS or partial archive — test unavailable storage and atomic replacement.
- Client configs with valid but unrelated strings, disabled entries, or unsupported syntax must not be reported registered — test each supported config shape and malformed/disabled states.
- Error/agent labels and argument values containing synthetic secrets must not be persisted in raw form — test trace serialization, preview, ZIP members, and TOC.

---

### Task 1: Doctor checks and registration

**Files:**
- Modify: `src/gef_mcp/server/doctor.py`
- Modify: `src/gef_mcp/server/cli.py`
- Test: `tests/test_cli_install.py`
- Test: `tests/test_doctor.py`
- Modify: `README.md`

**Interfaces:**
- Produces `Check(label: str, status: str, detail: str)` where status also accepts `UNKNOWN`.
- Produces `run_doctor(...) -> tuple[list[Check], bool]`; `bool` is false for required FAIL or UNKNOWN only.
- Produces `format_json(checks: list[Check], ok: bool) -> str` with schema version 1, overall result, and checks.

- [ ] **Step 1: Write failing tests** for nonzero/empty `gdb --version` results, unrelated `"gef-mcp"` strings, disabled registrations, malformed/unsupported configs, JSON schema, and UNKNOWN required status.
- [ ] **Step 2: Run tests to verify they fail.** Run: `uv run pytest tests/test_doctor.py tests/test_cli_install.py -q`. Expected: failures show current false PASS/substring behavior and missing JSON mode.
- [ ] **Step 3: Implement** strict GDB return/output validation; parse supported JSON/TOML configuration structures and validate named command/args fields; report unreadable or unsupported structures as UNKNOWN; add `doctor --json`; keep optional client config states nonblocking.
- [ ] **Step 4: Run tests to verify they pass.** Run: `uv run pytest tests/test_doctor.py tests/test_cli_install.py -q`. Expected: all tests pass, text output remains compatible, JSON is parseable and contains no config contents.
- [ ] **Step 5: Update README doctor documentation** with statuses, JSON schema, and required-check exit semantics.
- [ ] **Step 6: Commit** only if explicitly requested; otherwise leave changes uncommitted.

### Task 2: Opt-in private history and retention

**Files:**
- Modify: `src/gef_mcp/server/trace.py`
- Modify: `src/gef_mcp/server/app.py`
- Modify: `src/gef_mcp/server/http_server.py`
- Modify: `src/gef_mcp/server/hooks.py`
- Modify: `src/gef_mcp/server/cli.py`
- Modify: `src/gef_mcp/server/tools/meta.py`
- Test: `tests/test_trace.py`
- Test: `tests/test_hooks.py`
- Modify: `README.md`

**Interfaces:**
- `Trace(home, server_id=None, agent=None, enabled: bool | None=None, now: Callable[[], datetime] | None=None)`; default enabled state reads `GEF_MCP_TRACE`, default false.
- `Trace.call_started(call_id, tool, arguments)` and `call_finished(call_id, outcome, duration_ms, error=None)` persist only bounded, enumerated metadata.
- `Trace.record(event, **fields)` accepts only known event types and allowlisted fields.
- `prune_history(home, now=None) -> tuple[int, str | None]` removes only recognized, closed new-format trace files beyond seven days / 50 MiB; legacy files are untouched.
- `hooks.record(..., enabled: bool | None=None)` refuses persistence when history is disabled.

- [ ] **Step 1: Write failing tests** for default opt-out creating no trace/hook files, enabled trace fields excluding arguments/raw error/path, closed-only pruning, seven-day and 50 MiB bounds, legacy-file preservation, concurrent writers, and recording failure reporting.
- [ ] **Step 2: Run tests to verify they fail.** Run: `uv run pytest tests/test_trace.py tests/test_hooks.py -q`. Expected: failures demonstrate current default persistence and unfiltered metadata.
- [ ] **Step 3: Implement** safe fixed-schema events and generated IDs only; explicitly pass trace-enabled policy through stdio/HTTP startup and hook CLI; implement retention under cross-process lock using non-following file handling, and expose dropped/refused record counts without ever raising into MCP calls.
- [ ] **Step 4: Run tests to verify they pass.** Run: `uv run pytest tests/test_trace.py tests/test_hooks.py -q`. Expected: tests pass; no trace or hook-link files are created unless opted in.
- [ ] **Step 5: Update README and upgrade notes** documenting opt-in `GEF_MCP_TRACE=1`, retention limits, excluded fields, and legacy preservation.
- [ ] **Step 6: Commit** only if explicitly requested; otherwise leave changes uncommitted.

### Task 3: Previewable sanitized support exports

**Files:**
- Modify: `src/gef_mcp/server/logs.py`
- Modify: `src/gef_mcp/server/cli.py`
- Test: `tests/test_logs.py`
- Modify: `README.md`

**Interfaces:**
- `preview_archive(home=None, include_traces=False, max_bytes=...) -> dict` returns selected logical names, sizes, skipped reasons, and total bytes without writing.
- `build_archive(out, home=None, include_traces=False, max_bytes=...) -> dict` uses the same selection and sanitization policy and preserves the existing TOC filename/schema.

- [ ] **Step 1: Write failing tests** for default-only sanitized diagnostics, explicit trace-summary selection, preview/archive selection agreement, synthetic secret/path omission, size refusal, invalid member rejection, checksum verification, and preserving an existing destination on write/verification failure.
- [ ] **Step 2: Run tests to verify they fail.** Run: `uv run pytest tests/test_logs.py -q`. Expected: failures show raw debugger logs/traces are included and preview/limits are absent.
- [ ] **Step 3: Implement** logical diagnostic summaries only; exclude raw GDB logs, lock files, hook links, legacy traces, absolute paths and arbitrary files. Parse valid current-format traces into safe summaries only. Build to a private temporary file, validate member paths, sizes and checksums, then atomically replace destination.
- [ ] **Step 4: Run tests to verify they pass.** Run: `uv run pytest tests/test_logs.py -q`. Expected: selected payloads are sanitized and bounded; previous archive survives every failure.
- [ ] **Step 5: Add `logs --preview`, `--include-traces`, and `--max-bytes`**; ensure preview performs no writes and CLI output reports selected and skipped items.
- [ ] **Step 6: Update README** with export defaults, preview workflow, explicit trace inclusion, and size limit behavior.
- [ ] **Step 7: Commit** only if explicitly requested; otherwise leave changes uncommitted.

### Task 4: Integration and verification

**Files:**
- Modify: `tests/test_acceptance.py`
- Modify as needed: `tests/test_trace.py`, `tests/test_logs.py`, `tests/test_doctor.py`
- Modify: `README.md`

- [ ] **Step 1: Add acceptance tests** exercising trace opt-out and opt-in through startup, diagnostics JSON/text agreement, support preview and export, synthetic secrets in arguments/errors/paths, and byte-identical client config and legacy history.
- [ ] **Step 2: Run acceptance tests** with `uv run pytest tests/test_acceptance.py -q`. Expected: all pass and no secret sentinel appears in any new file or archive member.
- [ ] **Step 3: Run the complete suite** with `uv run pytest -q`. Expected: all tests pass.
- [ ] **Step 4: Run `git diff --check`**. Expected: no whitespace errors.
- [ ] **Step 5: Review** README claims against actual CLI behavior and report any pre-existing lint findings without silently broadening scope.
- [ ] **Step 6: Commit** only if explicitly requested; otherwise leave changes uncommitted.

## Closing

This plan follows the approved Phase 1 design. It does not include shared lifecycle refactoring or a dashboard. Implementation remains on the explicitly requested `main` branch.
