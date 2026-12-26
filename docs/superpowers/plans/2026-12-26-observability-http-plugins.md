# gef-mcp: observability, transport and agent-distribution plan

Date: 2026-12-26
Reference design studied: https://github.com/HexRaysSA/ida-mcp (structure only — no IDA-specific features).
Approved direction: **all three improvement tracks**, observability first.

## Intent and why

gef-mcp exists so an LLM agent can drive bata24/gef for vulnerability research.
The current server is functionally complete (sessions, catalog search, policy,
installer, doctor) but is a black box while it runs: the only record of what an
agent did is a bounded in-memory audit log that dies with the process, there is
no way to run the server except stdio, and integration with agent hosts is
limited to config-file registration. ida-mcp demonstrates a mature structure
for exactly these gaps: persistent schema-versioned session traces, a validated
log-archive export, a dashboard, agent-hook correlation, per-agent plugin
manifests with explicit env allowlists, and an embedding API. We adopt those
ideas, adapted to our session/policy model.

## Goals

- Every tool call is persisted to a JSONL trace with `call_id` pairing, agent
  tag, server id and pid; output payloads are never written, arguments are
  truncated; secrets (agent tokens) never land in traces.
- `gef-mcp logs` exports a schema-1 support ZIP (checksums, TOC, no tokens).
- `gef-mcp http` serves Streamable HTTP on loopback with token auth.
- Agent hosts can launch us with `--agent=<kind>`; the tag flows into traces,
  and Claude Code hooks can correlate an agent transcript with tool calls via
  `gef-mcp hook` link files.
- Per-agent plugin manifests ship in-repo (`.claude-plugin/`,
  `.codex-plugin/`, Antigravity `mcp_config.json`) with explicit env
  forwarding: `GEF_MCP_CAPABILITIES`, `GEF_MCP_HOME`, `GEF_MCP_ARTIFACTS`,
  `GEF_MCP_ID`, `GEF_MCP_AGENT`.

## Non-goals

- No IDA/Nexus/ZeroMCP dependencies; we stay on the official `mcp` SDK.
- No remote/network-exposed debugging by default: HTTP is loopback + token.
- No GEF modification; traces observe the bridge, they do not change it.
- Dashboard rendering is a follow-on phase after traces exist.

## Approaches (as approved)

1. **Observability first (recommended, doing first).** Trace + archive give
   visibility into agent behaviour — the project's hardest problem — with no
   transport or security-model change.
2. **Transport parity.** Streamable HTTP alongside stdio for multi-client and
   embedding use; loopback + token keeps the local-only security posture.
3. **Agent-distribution parity.** `--agent` tagging, hook correlation, plugin
   manifests with env allowlists (hosts strip shell env — this class of bug
   already bit us with lost capability grants).

## Constraints

- Server-side modules under `src/gef_mcp/server/` other than `app.py`/`cli.py`
  stay standard-library only (they may be imported inside GDB's interpreter).
- Official SDK only (`mcp>=2.0`); verify HTTP API against the installed SDK
  2.4.1 before writing code.
- Windows-side behaviour is tested through `wsl.exe` wrappers; server and agent
  run in WSL.
- Existing envelope/pagination/capability semantics do not change.
- Subagents never `git commit`; the orchestrator reviews, runs the full suite
  and commits per wave.

## Work breakdown and file ownership (wave 1, parallel, disjoint)

| Agent | Owns (may edit ONLY these) | Delivers |
|---|---|---|
| T (trace+logs) | `src/gef_mcp/server/trace.py`, `src/gef_mcp/server/logs.py`, `src/gef_mcp/server/app.py`, `src/gef_mcp/server/tools/meta.py`, `tests/test_trace.py`, `tests/test_logs.py` | `Trace` JSONL logger wired into `serve_stdio` and `Tools._run`; `build_archive()` schema-1 ZIP; tests |
| H (http) | `src/gef_mcp/server/http_server.py`, `tests/test_http_server.py` | `serve_http(host, port, token, agent)` over Streamable HTTP, loopback default, token auth; handshake test through the SDK client |
| M (hooks+manifests) | `src/gef_mcp/server/hooks.py`, `src/gef_mcp/server/install.py`, `.claude-plugin/plugin.json`, `.codex-plugin/mcp.json`, `mcp_config.json`, `tests/test_hooks.py` | `record()` hook-link writer + stale sweep; per-agent `GEF_MCP_AGENT` forwarding in installed entries; plugin manifests |
| Orchestrator (me) | `src/gef_mcp/server/cli.py`, `README.md`, plan/design docs, commits | `http`/`logs`/`hook`/`serve --agent` subcommands wired to the interfaces below, review, integration, commits |

Interfaces the orchestrator has already wired (agents implement exactly these):

- `trace.Trace(home, server_id=None, agent=None)` with `.record(event, **fields)`,
  `.call_started(call_id, tool, arguments)`, `.call_finished(call_id, outcome, duration_ms, error=None)`
  writing `<home>/sessions/<server-id>.jsonl`, records `{"v":1,"ts","server","pid","agent","event",...}`.
- `logs.build_archive(out, home=None) -> dict` with `{"archive", "files", "skipped"}`;
  TOC member `gef-mcp-logs.json`; never includes `agent.token*` or env secrets.
- `http_server.serve_http(host="127.0.0.1", port=8765, token=None, agent=None) -> None` (blocking;
  prints the URL and, when it generated one, the token).
- `hooks.record(*, agent, session_path, home=None) -> Path` writing
  `<home>/hooks/<agent>-<ts>.json` `{"v":1,"agent","session_path","ts"}`; links older than
  1h are swept; `serve_stdio` consumes fresh links at startup into trace `agent_session` fields (T).

## Later phases (after wave 1)

- Dashboard: `gef-mcp dashboard` rendering traces (per-call table, outcomes,
  durations, agent sessions) — depends on wave-1 trace format.
- Embedding API polish: expose `serve_stdio`/`serve_http`/build_server cleanly
  from the package for hub applications.
- Acceptance pass: end-to-end test driving a real owned session over HTTP with
  tracing enabled; doctor gains a `traces` check.

## Acceptance criteria (wave 1)

- `uv run pytest -q` green (baseline 130 tests + new ones).
- `gef-mcp serve --agent=opencode` writes trace records tagged `agent: opencode`;
  a breakpoint denial appears as a `call_finished` record with `outcome: denied`.
- `gef-mcp logs` produces a ZIP whose TOC checksums verify and which contains
  no token material.
- `gef-mcp http` serves on 127.0.0.1 and completes an MCP handshake with the
  SDK client using the token; non-loopback bind is refused.
- `gef-mcp hook --agent claude --session-path P` writes a link that the next
  server start consumes into its trace.
- Installed OpenCode entry for a tagged agent forwards `GEF_MCP_AGENT`.
