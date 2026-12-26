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

For OpenCode, run the installer:

```bash
uv run gef-mcp-install-opencode
```

It starts the server through the `mcp` package's stdio client and checks that all ten
tools answer, then merges a `mcp.servers.gef-mcp` entry into the OpenCode global config
(`~/.config/opencode/opencode.json`, or the Windows user's config when run from WSL,
wrapped in `wsl.exe`). Existing settings are preserved and the old file is kept as
`.bak`. Use `--config PATH`, `--name`, `--interpreter`, `--capabilities CSV`, or
`--no-verify` to override the defaults. The default grant is
`read,process-control,mutate-target,fs-write` (see Safety).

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
