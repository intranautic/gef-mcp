"""Shipped plugin manifests must launch a subcommand the CLI actually has."""

import json
from pathlib import Path

import pytest

from gef_mcp.server import cli

REPO_ROOT = Path(__file__).resolve().parents[1]
MANIFESTS = (
  ".claude-plugin/plugin.json",
  "mcp_config.json",
  ".codex-plugin/mcp.json",
)


def launch_entries(payload):
  """Every mapping in a manifest that carries command+args launch fields."""
  found = []

  def walk(node):
    if isinstance(node, dict):
      if "command" in node and "args" in node:
        found.append(node)
      for value in node.values():
        walk(value)
    elif isinstance(node, list):
      for value in node:
        walk(value)

  walk(payload)
  return found


@pytest.mark.parametrize("manifest", MANIFESTS)
def test_manifest_launches_valid_cli_subcommand(manifest):
  payload = json.loads((REPO_ROOT / manifest).read_text(encoding="utf-8"))
  entries = launch_entries(payload)
  assert entries, f"{manifest} has no command+args launch entry"
  for entry in entries:
    argv = [entry["command"], *entry["args"]]
    assert all(isinstance(token, str) for token in argv)
    gef_index = argv.index("gef-mcp")  # raises if the launcher never names gef-mcp
    rest = argv[gef_index + 1 :]
    assert rest, f"{manifest} launches gef-mcp without a subcommand: {argv}"
    assert rest[0] != "serve", f"{manifest} still launches the removed 'serve'"
    parsed = cli.build_parser().parse_args(rest)
    assert parsed.command == "stdio"


def test_stdio_help_runs_without_error():
  with pytest.raises(SystemExit) as exc:
    cli.main(["stdio", "--help"])
  assert exc.value.code == 0
