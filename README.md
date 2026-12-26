# gef-mcp

An MCP server that exposes the [bata24/gef](https://github.com/bata24/gef) GDB extension —
all 507 commands, including the QEMU-system/KGDB kernel suite — to LLM agents.

Design: `docs/superpowers/specs/2026-12-25-gef-mcp-design.md`
Plan: `docs/superpowers/plans/2026-12-25-gef-mcp-foundation.md`

## Quickstart

Requirements: Linux or WSL2, GDB built with Python 3.14, `uv`, and network access on
first run.

```bash
pip install .             # or: uv sync
uv run pytest -q          # unit tests plus integration tests against a real GDB
```

`pip install .` installs the `gef-mcp` server, the `mcp` SDK it needs, and the agent
shim (`gef_mcp_agent.py`) as an importable module — so `gef_session_open` finds the
agent whether you run from a checkout or from site-packages.

The first owned session clones the fork into `${GEF_MCP_HOME}` (default
`~/.local/share/gef-mcp`), pins the commit in `gef.lock`, and builds a dependency
venv next to `gef.py`. Your own GEF — `~/.gdbinit`, `~/.gef.rc`, `~/.gef/` and
`/tmp/gef` — is never read or written.

### MCP client configuration

There is one command, `gef-mcp`. With no arguments it serves over stdio (that is
how MCP clients launch it); these subcommands manage the install around it:

```bash
gef-mcp doctor                       # PASS/WARN/FAIL diagnostics for the whole install
gef-mcp install opencode             # register with OpenCode
gef-mcp install claude-code codex    # ...or several clients at once
gef-mcp install antigravity-cli cursor gemini-cli
gef-mcp http                         # serve over Streamable HTTP (loopback + token)
gef-mcp logs                         # export session traces to a support ZIP
gef-mcp hook --agent claude --session-path T   # link an agent transcript for correlation
```

Supported agents: `opencode`, `claude-code`, `codex`, `antigravity-cli` (alias
`agy`), `cursor`, `gemini-cli`. Clients with a native MCP management CLI
(Claude Code, Codex) are delegated to when their binary is present; the rest
get a direct global-config merge (`mcp.servers` for OpenCode, `mcpServers` for
Antigravity/Cursor/Gemini, `[mcp_servers.gef-mcp]` TOML for Codex), preserving
every other setting and keeping the old file as `.bak`. When run from WSL
against a Windows-side config or binary, the command is wrapped in `wsl.exe`.
Use `--config PATH`, `--name`, `--interpreter`, `--capabilities CSV`, or
`--no-verify` to override the defaults. The default grant is
`read,process-control,mutate-target,fs-write` (see Safety).

`gef-mcp doctor` checks (one PASS/WARN/FAIL line each): Python ≥3.14, the
official `mcp` SDK, `gdb`, the agent shim, the managed GEF instance, the
capability grant, a live MCP handshake over stdio (`--quick` skips it), and
whether each supported agent is detected and already has `gef-mcp` registered.
It exits non-zero only on a core FAIL.

### Session traces and support archives

Every tool call is appended to a JSONL trace under
`${GEF_MCP_HOME}/sessions/<server-id>.jsonl` — `call_started`/`call_finished`
paired by `call_id` with tool, truncated arguments, outcome
(`ok`/`command-error`/`timeout`/`error`/`denied`) and duration; agent-session
links recorded via `gef-mcp hook`. Raw output payloads and tokens are never
written. `gef-mcp logs` bundles those traces plus doctor diagnostics into a
schema-1 ZIP (`gef-mcp-logs.json` TOC with SHA-256 checksums). When an agent
host launches the server itself, forward the environment explicitly — hosts
do not pass your shell env through (the SDK's own stdio client strips it
too): `GEF_MCP_CAPABILITIES`, `GEF_MCP_HOME`, `GEF_MCP_ARTIFACTS`,
`GEF_MCP_ID`, `GEF_MCP_AGENT` (the shipped plugin manifests do this, and
`gef-mcp install` embeds it in the config it writes).

`gef-mcp http` serves the same tools over Streamable HTTP on loopback with
bearer-token auth (a token is generated and printed when not supplied); it
refuses non-loopback binds outright.

### Attaching to a GDB you already have open

In your own GDB, typically inside tmux:

```
(gdb) source /path/to/gef-mcp/src/gef_mcp_agent.py
(gdb) mcp-serve
```

`mcp-serve` prints a socket path and a one-time token. Hand both to the agent, which
calls `gef_session_attach` and then drives that session with the server's
capabilities, exactly like an owned one. GEF itself is never modified — the agent
registers plain GDB commands and reads GEF only through its public objects.

### Safety

You drive the agent through your MCP client, so sessions are built for autonomous
control: owned and attached sessions alike carry the server's capabilities
(`read,process-control,mutate-target,fs-write` by default). Attaching with
`gef_session_attach` is the consent point for your own GDB — you ran `mcp-serve`
and handed over the socket and token. Non-read commands still need
`allow_mutation=true` on the individual call, `fs-write` output is confined to the
artifacts root, and `host` commands (shell/python/source escapes) are **not**
granted unless you add `host` to `GEF_MCP_CAPABILITIES` deliberately. Capabilities
come from server configuration only; no tool call can raise them. Output is capped
and paginated, every non-read call is written to an audit log, and a command whose
output carries a GDB/GEF error line comes back `ok: false` / `status:
"command-error"` rather than success.

### Configuration

| Variable | Meaning |
|---|---|
| `GEF_MCP_HOME` | Managed home (default `~/.local/share/gef-mcp`) |
| `GEF_MCP_CAPABILITIES` | Comma-separated capabilities for owned and attached sessions (default `read,process-control,mutate-target,fs-write`; `host` is opt-in only) |
| `GEF_MCP_ARTIFACTS` | Root that `fs-write` commands are confined to (default `${GEF_MCP_HOME}/artifacts`) |

A hung command is cancelled automatically at its timeout, and `gef_interrupt` cancels
whatever the session is doing — including while GDB's main thread is blocked.

### Known limitation

`ropper` cannot be built on Python 3.14 — its `setup.py` uses `ast.Str`, removed in
Python 3.12, and the newest release still does. GEF's `ropper` and `rp` commands are
therefore unavailable in the managed instance. `capstone`, `unicorn` and
`keystone-engine` install normally; per-package status is recorded in `gef.lock`, and
the catalog reports which commands need which module.
