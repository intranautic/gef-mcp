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

There is one command, `gef-mcp`. Running it without arguments shows help.
Use `gef-mcp stdio` to serve over stdio; these subcommands manage the install:

```bash
gef-mcp stdio --agent opencode       # run the MCP server over stdio (--agent tags traces)
gef-mcp doctor                       # PASS/WARN/FAIL/UNKNOWN diagnostics for the whole install
gef-mcp doctor --json                # schema-versioned diagnostic JSON
gef-mcp doctor --timeout 60          # bound the live MCP handshake check (default 30 s)
gef-mcp install opencode             # register with OpenCode
gef-mcp install claude-code codex    # ...or several clients at once
gef-mcp install antigravity-cli cursor gemini-cli
gef-mcp http --agent opencode        # serve over Streamable HTTP (loopback + token)
gef-mcp logs --preview               # preview sanitized support-export contents
gef-mcp logs --include-traces        # include sanitized current-format trace summaries
gef-mcp hook --agent claude --session-path T   # needs history: GEF_MCP_TRACE=1 or --enable-history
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

`gef-mcp doctor` checks Python ≥3.14, the
official `mcp` SDK, `gdb`, the agent shim, the managed GEF instance, the
capability grant, a live MCP handshake over stdio (`--quick` skips it,
`--timeout` bounds it, default 30 s), and
whether each supported agent is detected and already has `gef-mcp` registered.
Registration is verified from the named server entry and launch fields rather
than a text search. `PASS` means verified, `WARN` is nonblocking, `FAIL` is a
failed required check, `SKIP` is deliberately omitted, and `UNKNOWN` means
doctor could not verify the evidence. Unverified required checks exit nonzero;
optional client-configuration issues do not block unrelated checks. Use
`--json` for schema-1 output containing an overall status and structured
checks; configuration contents are never printed.

### Session traces and support archives

When explicitly enabled, selected tool calls are appended to a JSONL trace under
`${GEF_MCP_HOME}/sessions/<generated-id>.jsonl` — `call_started`/`call_finished`
with known tool labels, outcomes, durations, and coarse error categories.
Arguments, raw errors, caller IDs, transcript paths, raw output, and tokens are
never written. `gef-mcp logs` defaults to an allowlisted diagnostic summary in
a schema-1 ZIP (`gef-mcp-logs.json` TOC with SHA-256 checksums). Raw debugger
logs, lock files, transcript links, legacy traces, source paths, and arbitrary
files are excluded. Use `--preview` to list logical members, sizes, and
exclusions without writing; `--include-traces` explicitly adds sanitized
summaries of recognized current-format records. Exports are limited to 10 MiB
by default (`--max-bytes` changes the bound), are verified before atomic
replacement, and leave an existing destination untouched on failure. When an agent
host launches the server itself, forward the environment explicitly — hosts
do not pass your shell env through (the SDK's own stdio client strips it
too): `GEF_MCP_CAPABILITIES`, `GEF_MCP_HOME`, `GEF_MCP_ARTIFACTS`,
`GEF_MCP_AGENT` (the shipped plugin manifests forward these, and
`gef-mcp install` embeds the agent label in the config it writes).

`gef-mcp http` serves the same tools over Streamable HTTP on loopback with
bearer-token auth (a token is generated and printed when not supplied); clients
send it as `Authorization: Bearer <token>` or, for clients that cannot set
headers, as an `X-gefmcp-token` header fallback. It refuses non-loopback binds
outright.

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
| `GEF_MCP_AGENT` | Agent host label recorded in session traces; set via `--agent` on `stdio`/`http` or forwarded by the host (unknown labels are dropped) |
| `GEF_MCP_TRACE` | Set to `1` to enable persistent session history (opt-in; see Traces) |

A hung command is cancelled automatically at its timeout, and `gef_interrupt` cancels
whatever the session is doing — including while GDB's main thread is blocked.

Persistent session history is disabled by default. To enable it, set
`GEF_MCP_TRACE=1` in the MCP server entry's environment; `gef-mcp install`
does not opt clients into history automatically. The `hook` command needs
persistent history enabled — `GEF_MCP_TRACE=1` in its environment or
`--enable-history` passed on the hook command — because it writes a
short-lived transcript-path handoff.

When enabled, history stores tool labels, known agent labels, outcomes,
durations, and coarse error categories only. It does not store arguments,
command output, raw errors, caller correlation IDs, transcript paths, or tokens.
Recognized closed history is limited to seven days and 50 MiB; legacy files are
never automatically removed.

### Releases

Cut a release from the GitHub UI: **Releases → Draft a new release**, create a
`v*` tag matching the `version` in `pyproject.toml`, write notes, publish.
Publishing runs the `release` workflow automatically: it builds the package
with `python -m build`, validates it with `twine check`, checks the tag
against the package version, uploads to PyPI via Trusted Publishing, and
attaches the identical files to the release page. PyPI rejects duplicate
versions, so bump `version` first. One-time PyPI trusted-publisher
registration is documented in `.github/workflows/release.yml`.

### Known limitation

`ropper` cannot be built on Python 3.14 — its `setup.py` uses `ast.Str`, removed in
Python 3.12, and the newest release still does. GEF's `ropper` and `rp` commands are
therefore unavailable in the managed instance. `capstone`, `unicorn` and
`keystone-engine` install normally; per-package status is recorded in `gef.lock`, and
the catalog reports which commands need which module.

GEF's `angr` command ships in the catalog but cannot run in the managed instance —
`angr` publishes no Python 3.14 wheels, so it is not provisioned in the managed venv
(like `ropper`; per-package status is recorded in `gef.lock`). `command_detail`
flags affected commands with a module note so the gap is visible up front.
