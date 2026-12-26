import json
import sys

import pytest

from gef_mcp.server import install_opencode


def test_install_merges_v2_entry_and_preserves_everything_else(tmp_path):
  config = tmp_path / "opencode.json"
  config.write_text(
    json.dumps(
      {
        "$schema": "https://opencode.ai/config.json",
        "model": "x",
        "mcp": {"servers": {"browse": {"type": "local", "command": ["browse", "mcp"]}}},
      },
      indent=2,
    )
  )

  result = install_opencode.install_opencode(
    config_path=config,
    command=["/usr/bin/python3", "-m", "gef_mcp.server.app"],
    verify=False,
  )

  data = json.loads(config.read_text())
  assert data["model"] == "x"
  assert data["mcp"]["servers"]["browse"] == {
    "type": "local",
    "command": ["browse", "mcp"],
  }
  assert data["mcp"]["servers"]["gef-mcp"] == {
    "type": "local",
    "command": ["/usr/bin/python3", "-m", "gef_mcp.server.app"],
  }
  assert result["name"] == "gef-mcp"
  assert result["config"] == str(config)
  assert (tmp_path / "opencode.json.bak").exists()


def test_install_creates_the_servers_section_when_absent(tmp_path):
  config = tmp_path / "opencode.json"
  config.write_text("{}")

  install_opencode.install_opencode(
    config_path=config, command=["gef-mcp"], verify=False
  )

  data = json.loads(config.read_text())
  assert data["mcp"]["servers"]["gef-mcp"] == {"type": "local", "command": ["gef-mcp"]}


def test_windows_config_gets_a_wsl_command():
  command = install_opencode.build_command(
    interpreter="/home/folly/gef-mcp/.venv/bin/python",
    windows=True,
    wsl="wsl.exe",
  )
  assert command[:3] == ["wsl.exe", "-e", "bash"]
  assert command[3] == "-lc"
  assert "exec /home/folly/gef-mcp/.venv/bin/python -m gef_mcp.server.app" in command[4]


def test_linux_config_gets_a_direct_command():
  command = install_opencode.build_command(
    interpreter="/usr/bin/python3", windows=False
  )
  assert command == ["/usr/bin/python3", "-m", "gef_mcp.server.app"]


def test_find_config_prefers_explicit_then_existing():
  explicit = "/tmp/x/opencode.json"
  assert install_opencode.find_config(explicit) == install_opencode.Path(explicit)

  configs = install_opencode.candidate_configs(home=install_opencode.Path("/home/u"))
  assert str(configs[0]).endswith(".config/opencode/opencode.json")


def test_windows_command_carries_owned_capabilities():
  caps = "read,process-control,mutate-target,fs-write"
  command = install_opencode.build_command(
    interpreter="/home/folly/gef-mcp/.venv/bin/python",
    windows=True,
    capabilities=caps,
  )
  assert command[4].startswith(f"GEF_MCP_CAPABILITIES={caps} exec ")


def test_linux_entry_sets_capabilities_in_environment(tmp_path):
  config = tmp_path / "opencode.json"
  config.write_text("{}")
  caps = "read,process-control,mutate-target,fs-write"
  install_opencode.install_opencode(
    config_path=config, command=["gef-mcp"], verify=False, capabilities=caps
  )
  entry = json.loads(config.read_text())["mcp"]["servers"]["gef-mcp"]
  assert entry["environment"] == {"GEF_MCP_CAPABILITIES": caps}


def test_default_capabilities_cover_owned_target_control():
  # owned sessions are MCP-launched and disposable: no other writer exists, so
  # they get target control by default. host (shell/source/python) stays out.
  assert install_opencode.DEFAULT_CAPABILITIES == (
    "read,process-control,mutate-target,fs-write"
  )
  import os

  from gef_mcp.server.app import capabilities_from_env

  saved = os.environ.pop("GEF_MCP_CAPABILITIES", None)
  try:
    assert capabilities_from_env() == frozenset(
      install_opencode.DEFAULT_CAPABILITIES.split(",")
    )
  finally:
    if saved is not None:
      os.environ["GEF_MCP_CAPABILITIES"] = saved


def test_verify_uses_the_mcp_client_and_lists_tools():
  names = install_opencode.verify_stdio(
    [sys.executable, "-m", "gef_mcp.server.app"], timeout=30.0
  )
  assert len(names) == 10
  assert "gef_search_commands" in names and "gef_interrupt" in names


def test_verify_reports_a_failing_server():
  with pytest.raises(install_opencode.VerifyError):
    install_opencode.verify_stdio(
      [sys.executable, "-c", "import sys; sys.exit(1)"], timeout=5.0
    )
