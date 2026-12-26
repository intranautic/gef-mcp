"""The single ``gef-mcp`` command: serve (default), install, doctor.

    gef-mcp                        run the MCP server over stdio
    gef-mcp install <agent>...     register the server with MCP clients
    gef-mcp doctor                 diagnose the installation

MCP clients launch the bare command, so no arguments must keep serving.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import sys

from gef_mcp.server import install


def _serve() -> int:
  from gef_mcp.server.app import serve_stdio

  serve_stdio()
  return 0


def _doctor(args: argparse.Namespace) -> int:
  from gef_mcp.server import doctor

  argv: list[str] = []
  if args.quick:
    argv.append("--quick")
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
      "Run with no arguments to serve over stdio; `install <agent>` registers "
      "the server with an MCP client; `doctor` diagnoses the installation."
    ),
  )
  parser.add_argument("--version", action="version", version=f"gef-mcp {version}")
  sub = parser.add_subparsers(dest="command")

  sub.add_parser("serve", help="run the MCP server over stdio (the default)")

  p_doctor = sub.add_parser("doctor", help="diagnose the installation")
  p_doctor.add_argument(
    "--quick", action="store_true", help="skip the MCP handshake check"
  )
  p_doctor.add_argument(
    "--timeout", type=float, default=30.0, help="handshake timeout in seconds"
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
  return parser


def main(argv: list[str] | None = None) -> int:
  parser = build_parser()
  args = parser.parse_args(argv)
  if args.command == "doctor":
    return _doctor(args)
  if args.command == "install":
    return _install(parser, args)
  return _serve()


if __name__ == "__main__":
  raise SystemExit(main())
