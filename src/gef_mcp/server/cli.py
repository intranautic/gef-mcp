"""The single ``gef-mcp`` command: stdio, install, doctor, http, logs, hook.

    gef-mcp                        show command help
    gef-mcp stdio                  run the MCP server over stdio
    gef-mcp install <agent>...     register the server with MCP clients
    gef-mcp doctor                 diagnose the installation
    gef-mcp http                   serve Streamable HTTP (loopback, token)
    gef-mcp logs                   export session traces to a support ZIP
    gef-mcp hook                   link an agent transcript to the next server start

MCP clients should launch ``gef-mcp stdio`` explicitly.
Subcommand implementations import lazily so none of them boot the server.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import os
import sys

from gef_mcp.server import install


def _doctor(args: argparse.Namespace) -> int:
  from gef_mcp.server import doctor

  argv: list[str] = []
  if args.quick:
    argv.append("--quick")
  if getattr(args, "json", False):
    argv.append("--json")
  if args.timeout != 30.0:
    argv += ["--timeout", str(args.timeout)]
  return doctor.main(argv)


def _install(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
  if args.config and len(args.agents) > 1:
    parser.error("--config applies to a single agent install")
  for agent in args.agents:
    try:
      install.resolve_agent(agent)
    except install.InstallError as exc:
      parser.error(str(exc))

  failed = 0
  for agent in args.agents:
    try:
      result = install.install_agent(
        agent,
        name=args.name,
        config_path=args.config,
        interpreter=args.interpreter,
        windows=True if args.windows else None,
        capabilities=args.capabilities,
        verify=not args.no_verify,
      )
    except (install.InstallError, install.VerifyError) as exc:
      print(f"install for {agent} failed: {exc}", file=sys.stderr)
      failed += 1
      continue
    print(
      f"installed {result['name']} for {result['agent']} "
      f"({result['method']}) into {result['config']}"
    )
    if result["tools"]:
      print(f"  verified: {len(result['tools'])} tools")
  return 1 if failed else 0


def build_parser() -> argparse.ArgumentParser:
  try:
    version = importlib.metadata.version("gef-mcp")
  except importlib.metadata.PackageNotFoundError:
    version = "0.1.0"
  parser = argparse.ArgumentParser(
    prog="gef-mcp",
    description=(
      "gef-mcp: the bata24/GEF GDB extension as an MCP server. "
      "Run `stdio` to serve over stdio; `install <agent>` registers "
      "the server with an MCP client; `doctor` diagnoses the installation."
    ),
  )
  parser.add_argument("--version", action="version", version=f"gef-mcp {version}")
  sub = parser.add_subparsers(dest="command")

  p_doctor = sub.add_parser("doctor", help="diagnose the installation")
  p_doctor.add_argument(
    "--quick", action="store_true", help="skip the MCP handshake check"
  )
  p_doctor.add_argument(
    "--timeout", type=float, default=30.0, help="handshake timeout in seconds"
  )
  p_doctor.add_argument(
    "--json", action="store_true", help="print schema-versioned JSON diagnostics"
  )

  p_install = sub.add_parser(
    "install",
    help=(
      "register gef-mcp with one or more MCP clients "
      f"(supported: {', '.join(install.supported_agents())})"
    ),
  )
  p_install.add_argument(
    "agents",
    nargs="+",
    metavar="AGENT",
    help=f"client to install for, one of: {', '.join(install.supported_agents())}",
  )
  p_install.add_argument("--config", help="config file to edit (single agent only)")
  p_install.add_argument(
    "--name", default=install.NAME, help="server name in the config"
  )
  p_install.add_argument(
    "--interpreter", help="Python interpreter the client should run"
  )
  p_install.add_argument(
    "--windows",
    action="store_true",
    help="wrap the command in wsl.exe (auto-detected from the config/binary path)",
  )
  p_install.add_argument(
    "--capabilities",
    default=install.DEFAULT_CAPABILITIES,
    help=f"GEF_MCP_CAPABILITIES grant (default: {install.DEFAULT_CAPABILITIES})",
  )
  p_install.add_argument(
    "--no-verify", action="store_true", help="skip the MCP handshake check"
  )

  p_stdio = sub.add_parser("stdio", help="run the MCP server over stdio")
  p_stdio.add_argument(
    "--agent",
    help="agent host launching this server; recorded in session traces",
  )

  p_http = sub.add_parser(
    "http", help="serve MCP over Streamable HTTP (loopback, token auth)"
  )
  p_http.add_argument(
    "--host", default="127.0.0.1", help="bind address (loopback default)"
  )
  p_http.add_argument("--port", type=int, default=8765, help="bind port")
  p_http.add_argument(
    "--token", help="bearer token clients must send; generated and printed when omitted"
  )
  p_http.add_argument("--agent", help="agent host launching this server")

  p_logs = sub.add_parser(
    "logs", help="export session traces and diagnostics to a support ZIP"
  )
  p_logs.add_argument("--out", default="gef-mcp-logs.zip", help="archive path to write")
  p_logs.add_argument(
    "--home",
    help="gef-mcp home to collect from (default GEF_MCP_HOME or ~/.local/share/gef-mcp)",
  )
  p_logs.add_argument(
    "--preview", action="store_true", help="show selected members and sizes without writing"
  )
  p_logs.add_argument(
    "--include-traces", action="store_true",
    help="include sanitized summaries of current-format traces",
  )
  p_logs.add_argument(
    "--max-bytes", type=int, default=10 * 1024 * 1024,
    help="maximum selected payload size (default: 10485760)",
  )

  p_hook = sub.add_parser(
    "hook",
    help="record an agent-session link for trace correlation (for agent hosts' hook integrations)",
  )
  p_hook.add_argument("--agent", required=True, help="agent host kind, e.g. claude")
  p_hook.add_argument(
    "--session-path", required=True, help="path of the agent transcript to correlate"
  )
  p_hook.add_argument(
    "--enable-history",
    action="store_true",
    help="allow writing a transcript-link handoff when persistent history is disabled",
  )
  return parser


def _serve(args: argparse.Namespace) -> int:
  if getattr(args, "agent", None):
    os.environ["GEF_MCP_AGENT"] = args.agent
  from gef_mcp.server.app import serve_stdio

  serve_stdio()
  return 0


def _http(args: argparse.Namespace) -> int:
  from gef_mcp.server.http_server import serve_http

  serve_http(host=args.host, port=args.port, token=args.token, agent=args.agent)
  return 0


def _logs(args: argparse.Namespace) -> int:
  from pathlib import Path

  from gef_mcp.server.logs import build_archive, preview_archive

  options = {
    "home": Path(args.home) if args.home else None,
    "include_traces": args.include_traces,
    "max_bytes": args.max_bytes,
  }
  if args.preview:
    result = preview_archive(**options)
    print(f"preview: {len(result['files'])} files ({result['total_bytes']} bytes)")
  else:
    result = build_archive(out=args.out, **options)
    print(f"wrote {result['archive']} ({len(result['files'])} files)")
  for name in result["files"]:
    print(f"  {name}")
  for item in result.get("skipped", []):
    print(f"  skipped: {item}")
  return 0


def _hook(args: argparse.Namespace) -> int:
  from pathlib import Path

  from gef_mcp.server.hooks import record

  path = record(
    agent=args.agent,
    session_path=args.session_path,
    enabled=True if args.enable_history else None,
  )
  print(f"hook link written: {Path(path)}")
  return 0


def main(argv: list[str] | None = None) -> int:
  parser = build_parser()
  if argv is None:
    argv = sys.argv[1:]
  if not argv:
    parser.print_help()
    return 0
  args = parser.parse_args(argv)
  if args.command == "doctor":
    return _doctor(args)
  if args.command == "install":
    return _install(parser, args)
  if args.command == "http":
    return _http(args)
  if args.command == "logs":
    return _logs(args)
  if args.command == "hook":
    return _hook(args)
  if args.command == "stdio":
    return _serve(args)
  parser.print_help()
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
