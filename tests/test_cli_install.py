import json
import platform
import stat
import tomllib
from pathlib import Path

import pytest

from gef_mcp.server import cli, doctor, install

REPO = Path(__file__).resolve().parent.parent
CAPS = "read,process-control,mutate-target,fs-write"


def test_only_one_console_command_exists():
  data = tomllib.loads((REPO / "pyproject.toml").read_text())
  assert set(data["project"]["scripts"]) == {"gef-mcp"}


def test_registry_covers_named_agents_and_aliases():
  names = install.supported_agents()
  for expected in (
    "opencode",
    "claude-code",
    "codex",
    "antigravity-cli",
    "cursor",
    "gemini-cli",
  ):
    assert expected in names
  assert install.resolve_agent("agy").name == "antigravity-cli"
  assert install.resolve_agent("claude").name == "claude-code"
  assert install.resolve_agent("gemini").name == "gemini-cli"
  with pytest.raises(install.InstallError):
    install.resolve_agent("bogus-agent")


def _install(agent, config: Path, **kw):
  kw.setdefault("verify", False)
  kw.setdefault("capabilities", CAPS)
  kw.setdefault("interpreter", "/usr/bin/python3")
  return install.install_agent(agent, config_path=config, **kw)


def test_install_opencode_shape(tmp_path):
  config = tmp_path / "opencode.json"
  config.write_text(json.dumps({"model": "x", "mcp": {"servers": {"other": {}}}}))
  _install("opencode", config)
  data = json.loads(config.read_text())
  assert data["model"] == "x"
  assert data["mcp"]["servers"]["other"] == {}
  entry = data["mcp"]["servers"]["gef-mcp"]
  assert entry["type"] == "local"
  assert entry["command"] == ["/usr/bin/python3", "-m", "gef_mcp.server.app"]
  assert entry["environment"] == {"GEF_MCP_CAPABILITIES": CAPS, "GEF_MCP_AGENT": "opencode"}
  assert Path(str(config) + ".bak").exists()


@pytest.mark.parametrize(
  "agent,rel",
  [
    ("antigravity-cli", ".gemini/config/mcp_config.json"),
    ("cursor", ".cursor/mcp.json"),
    ("gemini-cli", ".gemini/settings.json"),
  ],
)
def test_install_mcpservers_shape(agent, rel, tmp_path):
  config = tmp_path / rel
  result = _install(agent, config)
  data = json.loads(config.read_text())
  entry = data["mcpServers"]["gef-mcp"]
  assert entry["command"] == "/usr/bin/python3"
  assert entry["args"] == ["-m", "gef_mcp.server.app"]
  assert entry["env"] == {"GEF_MCP_CAPABILITIES": CAPS, "GEF_MCP_AGENT": agent}
  assert result["config"] == str(config)


def test_windows_launch_wraps_in_wsl_with_inline_env():
  launch = install.build_launch(
    "/home/u/.venv/bin/python", windows=True, capabilities=CAPS
  )
  assert launch[:3] == ["wsl.exe", "-e", "bash"]
  assert launch[4].startswith(f"GEF_MCP_CAPABILITIES={CAPS} exec ")


@pytest.mark.parametrize(
  "release,path,expected",
  [
    ("6.8.0-generic", "/mnt/data/config.json", False),
    ("6.8.0-generic", "/mnt/c/Users/user/config.json", False),
    ("6.6.87.2-microsoft-standard-WSL2", "/mnt/c/Users/user/config.json", True),
    ("6.6.87.2-microsoft-standard-WSL2", "/mnt/data/config.json", False),
    ("6.6.87.2-microsoft-standard-WSL2", "/home/user/config.json", False),
  ],
)
def test_windows_path_detection_requires_wsl_and_drive_mount(
  monkeypatch, release, path, expected
):
  monkeypatch.setattr(platform, "release", lambda: release)
  assert install._is_windows_path(path) is expected


def test_native_linux_discovery_does_not_run_windows_programs(monkeypatch):
  monkeypatch.setattr(platform, "release", lambda: "6.8.0-generic")
  calls = []

  def record_command(command, **_kwargs):
    calls.append(command)
    raise FileNotFoundError(command[0])

  monkeypatch.setattr(install.subprocess, "run", record_command)
  assert install.windows_candidates(install.AGENTS["cursor"]) == []
  assert calls == []


def test_install_never_enables_persistent_history_implicitly(tmp_path, monkeypatch):
  monkeypatch.setenv("GEF_MCP_TRACE", "1")
  config = tmp_path / "mcp.json"
  _install("cursor", config)
  entry = json.loads(config.read_text())["mcpServers"]["gef-mcp"]
  assert "GEF_MCP_TRACE" not in entry["env"]


def test_install_does_not_enable_history_by_default(tmp_path, monkeypatch):
  monkeypatch.delenv("GEF_MCP_TRACE", raising=False)
  config = tmp_path / "mcp.json"
  _install("cursor", config)
  entry = json.loads(config.read_text())["mcpServers"]["gef-mcp"]
  assert "GEF_MCP_TRACE" not in entry["env"]


def _fake_cli(tmp_path: Path, name: str) -> Path:
  bindir = tmp_path / "bin"
  bindir.mkdir(exist_ok=True)
  script = bindir / name
  script.write_text('#!/bin/sh\nprintf \'%s\\n\' "$@" >> "$FAKE_CLI_LOG"\nexit 0\n')
  script.chmod(script.stat().st_mode | stat.S_IEXEC)
  return script


def test_install_claude_code_delegates_to_native_cli(tmp_path, monkeypatch):
  fake = _fake_cli(tmp_path, "claude")
  log = tmp_path / "claude.log"
  monkeypatch.setenv("FAKE_CLI_LOG", str(log))
  monkeypatch.setattr(
    install.shutil,
    "which",
    lambda name, path=None: str(fake) if name == "claude" else None,
  )

  result = install.install_agent(
    "claude-code", verify=False, capabilities=CAPS, interpreter="/usr/bin/python3"
  )
  argv = log.read_text().splitlines()
  assert argv[:2] == ["mcp", "add"]
  assert "--env" in argv and f"GEF_MCP_CAPABILITIES={CAPS}" in argv
  assert "--transport" in argv and "--scope" in argv and "user" in argv
  assert "gef-mcp" in argv and "--" in argv
  assert argv[argv.index("--") + 1] == "/usr/bin/python3"
  assert result["method"] == "native"


def test_install_codex_delegates_to_native_cli(tmp_path, monkeypatch):
  fake = _fake_cli(tmp_path, "codex")
  log = tmp_path / "codex.log"
  monkeypatch.setenv("FAKE_CLI_LOG", str(log))
  monkeypatch.setattr(
    install.shutil,
    "which",
    lambda name, path=None: str(fake) if name == "codex" else None,
  )

  install.install_agent(
    "codex", verify=False, capabilities=CAPS, interpreter="/usr/bin/python3"
  )
  argv = log.read_text().splitlines()
  assert argv[:2] == ["mcp", "add"]
  assert "gef-mcp" in argv
  assert argv[argv.index("--") + 1] == "/usr/bin/python3"


def test_install_codex_falls_back_to_toml(tmp_path, monkeypatch):
  monkeypatch.setattr(install.shutil, "which", lambda name, path=None: None)
  config = tmp_path / "config.toml"
  config.write_text('model = "x"\n')

  _install("codex", config)
  text = config.read_text()
  assert 'model = "x"' in text
  assert "[mcp_servers.gef-mcp]" in text
  assert 'command = "/usr/bin/python3"' in text
  assert '"-m"' in text and '"gef_mcp.server.app"' in text
  assert "GEF_MCP_CAPABILITIES" in text

  _install("codex", config)  # idempotent replace, not a duplicate section
  assert config.read_text().count("[mcp_servers.gef-mcp]") == 1


def test_doctor_quick_reports_core_checks(tmp_path):
  checks, ok = doctor.run_doctor(quick=True, gef_home=tmp_path / "missing-home")
  by_label = {c.label: c for c in checks}
  assert by_label["python"].status == "PASS"
  assert by_label["mcp-sdk"].status == "PASS"
  assert "2." in by_label["mcp-sdk"].detail
  assert by_label["capabilities"].status == "PASS"
  assert by_label["managed-gef"].status == "WARN"
  assert by_label["server-handshake"].status == "SKIP"
  assert ok is True


def test_cli_help_and_unknown_agent(capsys):
  with pytest.raises(SystemExit) as exc:
    cli.main(["--help"])
  assert exc.value.code == 0
  out = capsys.readouterr().out
  assert "install" in out and "doctor" in out


def test_doctor_json_cli_option_is_forwarded(monkeypatch):
  seen = []
  monkeypatch.setattr(doctor, "main", lambda argv: seen.extend(argv) or 0)

  assert cli.main(["doctor", "--quick", "--json"]) == 0

  assert seen == ["--quick", "--json"]


def test_logs_preview_cli_does_not_create_archive(tmp_path, monkeypatch, capsys):
  from gef_mcp.server import logs

  home = tmp_path / "home"
  home.mkdir()
  monkeypatch.setattr(logs, "default_home", lambda: home)

  assert cli.main(["logs", "--preview", "--out", str(tmp_path / "never.zip")]) == 0

  assert "preview:" in capsys.readouterr().out
  assert not (tmp_path / "never.zip").exists()

  with pytest.raises(SystemExit) as exc:
    cli.main(["install", "bogus-agent"])
  assert exc.value.code == 2


def test_cli_no_args_shows_help_and_stdio_starts_server(monkeypatch, capsys):
  seen = []
  monkeypatch.setattr(cli, "_serve", lambda args: seen.append(args) or 0)
  assert cli.main([]) == 0
  assert not seen
  assert "usage: gef-mcp" in capsys.readouterr().out
  assert cli.main(["stdio"]) == 0
  assert len(seen) == 1
  with pytest.raises(SystemExit) as exc:
    cli.main(["serve"])
  assert exc.value.code == 2


def test_cli_install_cursor_end_to_end(tmp_path, capsys):
  config = tmp_path / "mcp.json"
  code = cli.main(
    [
      "install",
      "cursor",
      "--config",
      str(config),
      "--interpreter",
      "/usr/bin/python3",
      "--no-verify",
    ]
  )
  assert code == 0
  assert "cursor" in capsys.readouterr().out
  assert (
    json.loads(config.read_text())["mcpServers"]["gef-mcp"]["command"]
    == "/usr/bin/python3"
  )


def test_cli_doctor_quick_exit_zero(capsys):
  assert cli.main(["doctor", "--quick"]) == 0
  out = capsys.readouterr().out
  assert "PASS" in out and "mcp-sdk" in out


def test_console_entry_passes_sys_argv_to_cli(monkeypatch):
  import sys

  from gef_mcp.server import app
  seen = []
  monkeypatch.setattr(cli, "_doctor", lambda args: seen.append(args) or 0)
  monkeypatch.setattr(sys, "argv", ["gef-mcp", "doctor", "--quick"])
  assert app.main() == 0
  assert seen and seen[0].quick
