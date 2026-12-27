# gef-mcp

`gef-mcp` connects AI agents to [bata24/gef](https://github.com/bata24/gef), a
GDB extension. It exposes GEF's commands—including its QEMU/KGDB kernel
debugging tools—through the Model Context Protocol (MCP).

## Install

Requirements: native Linux (WSL is optional), Python 3.14+, GDB built with
Python 3.14+, Git, and network access on first run. Use the same Python
major/minor version for the server and GDB so GEF's managed dependency
environment matches GDB.

### Native Linux

Check the Python embedded in GDB before installing:

```bash
gdb -q -nx -batch -ex 'python import sys; print(sys.version)'
```

Installing a newer standalone Python does **not** upgrade GDB's embedded
Python. If this command reports a version below 3.14 or no Python support,
install a compatible GDB package or build GDB with
`--with-python=/absolute/path/to/python3.14`. Ensure that GDB is on `PATH`
when starting the MCP client.

Install in a virtual environment and register it with an MCP client:

```bash
python3.14 -m venv ~/.local/share/gef-mcp-server
~/.local/share/gef-mcp-server/bin/python -m pip install gef-mcp
source ~/.local/share/gef-mcp-server/bin/activate
gef-mcp doctor
gef-mcp install opencode
```

Native Linux clients launch the installed Python directly; no Windows tools
or WSL installation are needed. Normal Linux mount points under `/mnt` are
supported. On WSL, standard Windows drive paths such as `/mnt/c/...` are
auto-detected; use `--windows` for a Windows client on a custom mount path.

Supported install identifiers: `opencode`, `claude-code`, `codex`,
`antigravity-cli` (also `antigravity` or `agy`), `cursor`, and `gemini-cli`
(also `gemini`). You can register more than one at a time:

```bash
gef-mcp install claude-code codex
```

When available, Claude Code and Codex are configured through their native MCP
management commands. Other clients use a config merge that preserves existing
settings and saves the previous file as `.bak`; registration is verified before
the command finishes. When run from WSL against a Windows-side config or
client, the command uses `wsl.exe` as needed.

The first owned GDB session downloads the pinned GEF fork and prepares its
managed environment under `~/.local/share/gef-mcp`; the pinned commit is
recorded in `gef.lock`. It does not read or modify your own `~/.gdbinit`,
`~/.gef.rc`, `~/.gef/`, or `/tmp/gef`.

## Check your setup

Run the diagnostic before starting a session:

```bash
gef-mcp doctor
```

It checks Python, GDB's embedded Python, the managed GEF installation, MCP
communication, and supported client registrations. For machine-readable output,
use `gef-mcp doctor --json` (schema version 1; configuration contents are not
printed). Use `gef-mcp doctor --quick` to skip the live MCP handshake.

`PASS` means verified, `WARN` is nonblocking, `FAIL` is a failed required
check, `SKIP` is deliberately omitted, and `UNKNOWN` means the check could not
be verified. Unverified required checks make `doctor` exit nonzero; optional
client-configuration issues do not block unrelated checks.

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

The HTTP server prints a generated token if you do not provide one. Clients send
it as `Authorization: Bearer <token>`; clients that cannot set that header can
use `X-gefmcp-token`.

To let an agent use a GDB session you already have open, source the shipped
agent shim from that GDB and start the MCP bridge:

```gdb
(gdb) source /path/to/gef_mcp_agent.py
(gdb) mcp-serve
```

Give the printed socket path and one-time token to the agent, which can then
attach with `gef_session_attach`. To locate the installed shim, run
`python -c "import gef_mcp_agent; print(gef_mcp_agent.__file__)"` in the same
Python environment as GDB.

## Session history and support

Persistent session history is disabled by default. To enable it, set
`GEF_MCP_TRACE=1` in the MCP server environment. History contains tool labels,
agent labels, outcomes, durations, and coarse error categories—not command
arguments, output, raw errors, transcript paths, or tokens.

Recognized closed history is retained for up to seven days and 50 MiB. Legacy
history files are never removed automatically.

Support archives exclude raw debugger logs and arbitrary files. Use
`gef-mcp logs --preview` to inspect included members and exclusions before
writing. Archives are limited to 10 MiB by default; `--max-bytes` changes the
limit. The archive is verified before it replaces a destination, so a failed
export leaves an existing file untouched. Use `--include-traces` to include
sanitized summaries of recognized current-format trace records.

The `hook` command needs persistent history enabled with `GEF_MCP_TRACE=1` or
`--enable-history`:

```bash
gef-mcp hook --agent claude --session-path /path/to/session
```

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
GEF itself is not modified: the agent registers plain GDB commands and reads
GEF through its public objects. If GDB or GEF reports an error, the tool result
is `ok: false` with `status: "command-error"`.

## Configuration

| Variable | Purpose | Default |
|---|---|---|
| `GEF_MCP_HOME` | Managed GEF files and session data | `~/.local/share/gef-mcp` |
| `GEF_MCP_CAPABILITIES` | Capabilities granted to sessions | `read,process-control,mutate-target,fs-write` |
| `GEF_MCP_ARTIFACTS` | Where `fs-write` commands may write | `${GEF_MCP_HOME}/artifacts` |
| `GEF_MCP_AGENT` | Agent label recorded with session traces; set with `--agent` on `stdio` or `http`; unknown labels are dropped | unset |
| `GEF_MCP_TRACE` | Enable persistent session history when set to `1` | disabled |

Use `--config PATH`, `--name`, `--interpreter`, `--capabilities CSV`, and
`--no-verify` with `gef-mcp install` to customize registration. Use `--timeout`
with `gef-mcp doctor` to change its live MCP handshake timeout.

## Known limitations

- GEF's `ropper` and `rp` commands are unavailable in the managed environment:
  the current `ropper` release uses Python APIs removed before Python 3.14.
  `capstone`, `unicorn`, and `keystone-engine` install normally. Per-package
  status is recorded in `gef.lock`, and command details identify required
  modules.
- GEF's `angr` command is listed but cannot run in the managed environment
  because `angr` does not publish Python 3.14 wheels. Command details identify
  this missing dependency.

## Contributing

For local development, tests, design notes, and release instructions, see
[Development](docs/development.md).
