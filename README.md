# gef-mcp

`gef-mcp` connects AI agents to [bata24/gef](https://github.com/bata24/gef), a
GDB extension. It exposes GEF's commands—including its QEMU/KGDB kernel
debugging tools—through the Model Context Protocol (MCP).

## Install

Requirements: Linux or WSL2, GDB built with Python 3.14, and network access on
first run.

Install the package and register it with an MCP client:

```bash
pip install gef-mcp
gef-mcp install opencode
```

Supported clients: OpenCode, Claude Code, Codex, Antigravity CLI, Cursor, and
Gemini CLI. You can register more than one at a time:

```bash
gef-mcp install claude-code codex
```

The first owned GDB session downloads the pinned GEF fork and prepares its
managed environment under `~/.local/share/gef-mcp`. It does not read or modify
your own `~/.gdbinit`, `~/.gef.rc`, `~/.gef/`, or `/tmp/gef`.

## Check your setup

Run the diagnostic before starting a session:

```bash
gef-mcp doctor
```

It checks the Python and GDB prerequisites, the managed GEF installation, MCP
communication, and supported client registrations. For machine-readable output,
use `gef-mcp doctor --json`.

## Use

The client registration command configures the MCP server for your client. You
can also run the server directly:

```bash
gef-mcp stdio --agent opencode
```

Useful commands:

| Command | What it does |
|---|---|
| `gef-mcp doctor` | Check the installation and client setup |
| `gef-mcp logs --preview` | Preview a sanitized support archive |
| `gef-mcp logs --include-traces` | Include sanitized, recognized trace summaries in an archive |
| `gef-mcp http --agent opencode` | Serve the same tools over authenticated, loopback-only HTTP |

The HTTP server generates a token if you do not provide one. Clients send it as
`Authorization: Bearer <token>`; clients that cannot set that header can use
`X-gefmcp-token`.

To let an agent use a GDB session you already have open, source the shipped
agent shim from that GDB and start the MCP bridge:

```gdb
(gdb) source /path/to/gef_mcp_agent.py
(gdb) mcp-serve
```

Give the printed socket path and one-time token to the agent, which can then
attach with `gef_session_attach`.

## Session history and support

Persistent session history is disabled by default. To enable it, set
`GEF_MCP_TRACE=1` in the MCP server environment. History contains tool labels,
agent labels, outcomes, durations, and coarse error categories—not command
arguments, output, raw errors, transcript paths, or tokens.

Support archives are sanitized and exclude raw debugger logs and arbitrary
files. Use `gef-mcp logs --preview` to inspect what would be included before
writing an archive. The `gef-mcp hook` command requires history to be enabled
with `GEF_MCP_TRACE=1` or `--enable-history`.

## Safety and permissions

Sessions can control GDB and the target process. The default capabilities are
`read`, `process-control`, `mutate-target`, and `fs-write`. Mutating commands
require `allow_mutation=true` on each call, and file-writing commands are
confined to the configured artifacts directory. Host commands such as shell,
Python, and source escapes are not enabled unless you deliberately add the
`host` capability. Capabilities come from server configuration; an agent cannot
grant itself additional permissions through a tool call.

When attaching to your own GDB, starting `mcp-serve` and handing over its socket
and token is the consent point. Persistent session history is off by default.
Non-read operations are audited, and output is capped and paginated.
Hung commands are cancelled at their timeout; `gef_interrupt` cancels an active
operation.

## Configuration

| Variable | Purpose | Default |
|---|---|---|
| `GEF_MCP_HOME` | Managed GEF files and session data | `~/.local/share/gef-mcp` |
| `GEF_MCP_CAPABILITIES` | Capabilities granted to sessions | `read,process-control,mutate-target,fs-write` |
| `GEF_MCP_ARTIFACTS` | Where `fs-write` commands may write | `${GEF_MCP_HOME}/artifacts` |
| `GEF_MCP_AGENT` | Agent label recorded with session traces | unset |
| `GEF_MCP_TRACE` | Enable persistent session history when set to `1` | disabled |

Use `--config PATH`, `--name`, `--interpreter`, `--capabilities CSV`, and
`--no-verify` with `gef-mcp install` to customize registration. Use `--timeout`
with `gef-mcp doctor` to change its live MCP handshake timeout.

## Known limitations

- GEF's `ropper` and `rp` commands are unavailable in the managed environment:
  the current `ropper` release uses Python APIs removed before Python 3.14.
  Per-package installation status is recorded in `gef.lock`.
- GEF's `angr` command is listed but cannot run in the managed environment
  because `angr` does not publish Python 3.14 wheels. Command details identify
  this missing dependency.

## Contributing

For local development, tests, design notes, and release instructions, see
[Development](docs/development.md).
