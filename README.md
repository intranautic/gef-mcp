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
`.bak`. Use `--config PATH`, `--name`, `--interpreter`, or `--no-verify` to override
the defaults.

### Attaching to a GDB you already have open

In your own GDB, typically inside tmux:

```
(gdb) source /path/to/gef-mcp/src/gef_mcp_agent.py
(gdb) mcp-serve
```

`mcp-serve` prints a socket path and a one-time token. Hand both to the agent, which
calls `gef_session_attach`. Nothing about your session is changed, and GEF itself is
never modified — the agent registers plain GDB commands and reads GEF only through
its public objects.

### Safety

Everything is read-only by default. A mutating command needs `allow_mutation=true` on
the call; process-control and host commands additionally need a session capability
granted out of band, which the model cannot raise. Output is capped and paginated, and
every non-read call is written to an audit log.

A session you attach to with `gef_session_attach` is **always read-only**, whatever the
server was started with: the server's capabilities were granted for sessions it owns,
and your live debugger has not consented to more.

### Configuration

| Variable | Meaning |
|---|---|
| `GEF_MCP_HOME` | Managed home (default `~/.local/share/gef-mcp`) |
| `GEF_MCP_CAPABILITIES` | Comma-separated capabilities for owned sessions (default `read`) |
| `GEF_MCP_ARTIFACTS` | Root that `fs-write` commands are confined to |

A hung command is cancelled automatically at its timeout, and `gef_interrupt` cancels
whatever the session is doing — including while GDB's main thread is blocked.

### Known limitation

`ropper` cannot be built on Python 3.14 — its `setup.py` uses `ast.Str`, removed in
Python 3.12, and the newest release still does. GEF's `ropper` and `rp` commands are
therefore unavailable in the managed instance. `capstone`, `unicorn` and
`keystone-engine` install normally; per-package status is recorded in `gef.lock`, and
the catalog reports which commands need which module.
