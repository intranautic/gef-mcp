import json
import subprocess

import pytest

from gef_mcp.server import doctor


@pytest.mark.parametrize(
  "output,returncode,status",
  [
    ("GEF_MCP_PYTHON=[3, 14, 0]\n", 0, "PASS"),
    ("GEF_MCP_PYTHON=[3, 12, 3]\n", 0, "FAIL"),
    ("Python scripting is not supported in this copy of GDB.\n", 1, "FAIL"),
    ("", 0, "FAIL"),
  ],
)
def test_gdb_checks_embedded_python(monkeypatch, output, returncode, status):
  monkeypatch.setattr(doctor.shutil, "which", lambda _name: "/usr/bin/gdb")

  def probe(command, **_kwargs):
    if command == ["/usr/bin/gdb", "--version"]:
      return subprocess.CompletedProcess(command, 0, "GNU gdb 16.1\n", "")
    return subprocess.CompletedProcess(command, returncode, output, "")

  monkeypatch.setattr(doctor.subprocess, "run", probe)
  check = doctor._check_gdb()
  assert check.status == status
  assert "Python" in check.detail


def test_gdb_nonzero_version_probe_is_not_pass(monkeypatch):
  monkeypatch.setattr(doctor.shutil, "which", lambda _name: "/usr/bin/gdb")

  def failed_probe(*_args, **_kwargs):
    return subprocess.CompletedProcess(
      args=["gdb", "--version"], returncode=1, stdout="GNU gdb 16.1", stderr=""
    )

  monkeypatch.setattr(doctor.subprocess, "run", failed_probe)

  check = doctor._check_gdb()

  assert check.status == "FAIL"


def test_registration_requires_named_server_entry(monkeypatch, tmp_path):
  from gef_mcp.server import install

  spec = install.AGENTS["cursor"]
  config = tmp_path / "mcp.json"
  config.write_text(json.dumps({"note": "gef-mcp appears here"}))
  monkeypatch.setattr(install, "all_candidates", lambda *_args, **_kwargs: [config])
  monkeypatch.setattr(doctor.shutil, "which", lambda _name: None)

  check = doctor._agent_installed(spec, tmp_path)

  assert check.status == "WARN"
  assert "not registered" in check.detail


def test_registration_reports_disabled_named_server(monkeypatch, tmp_path):
  from gef_mcp.server import install

  spec = install.AGENTS["cursor"]
  config = tmp_path / "mcp.json"
  config.write_text(
    json.dumps(
      {
        "mcpServers": {
          "gef-mcp": {
            "command": "gef-mcp",
            "args": [],
            "disabled": True,
          }
        }
      }
    )
  )
  monkeypatch.setattr(install, "all_candidates", lambda *_args, **_kwargs: [config])
  monkeypatch.setattr(doctor.shutil, "which", lambda _name: None)

  check = doctor._agent_installed(spec, tmp_path)

  assert check.status == "WARN"
  assert "disabled" in check.detail


def test_registration_reports_malformed_config_as_unknown(monkeypatch, tmp_path):
  from gef_mcp.server import install

  spec = install.AGENTS["cursor"]
  config = tmp_path / "mcp.json"
  config.write_text('{"mcpServers":')
  monkeypatch.setattr(install, "all_candidates", lambda *_args, **_kwargs: [config])
  monkeypatch.setattr(doctor.shutil, "which", lambda _name: None)

  check = doctor._agent_installed(spec, tmp_path)

  assert check.status == "UNKNOWN"
  assert "cannot verify" in check.detail


def test_open_code_registration_uses_mcp_servers_shape(monkeypatch, tmp_path):
  from gef_mcp.server import install

  spec = install.AGENTS["opencode"]
  config = tmp_path / "opencode.json"
  config.write_text(
    json.dumps(
      {
        "mcp": {
          "servers": {
            "gef-mcp": {"type": "local", "command": ["gef-mcp"], "enabled": True}
          }
        }
      }
    )
  )
  monkeypatch.setattr(install, "all_candidates", lambda *_args, **_kwargs: [config])
  monkeypatch.setattr(doctor.shutil, "which", lambda _name: None)

  check = doctor._agent_installed(spec, tmp_path)

  assert check.status == "PASS"


def test_jsonc_configuration_is_unknown_not_false_pass(monkeypatch, tmp_path):
  from gef_mcp.server import install

  spec = install.AGENTS["opencode"]
  config = tmp_path / "opencode.jsonc"
  config.write_text('{"mcp": {"servers": {}}}')
  monkeypatch.setattr(install, "all_candidates", lambda *_args, **_kwargs: [config])
  monkeypatch.setattr(doctor.shutil, "which", lambda _name: None)

  check = doctor._agent_installed(spec, tmp_path)

  assert check.status == "UNKNOWN"


def test_jsonc_configuration_with_valid_server_is_still_unknown(monkeypatch, tmp_path):
  from gef_mcp.server import install

  spec = install.AGENTS["opencode"]
  config = tmp_path / "opencode.jsonc"
  config.write_text(
    '{"mcp": {"servers": {"gef-mcp": '
    '{"type":"local","command":["gef-mcp"]}}}}'
  )
  monkeypatch.setattr(install, "all_candidates", lambda *_args, **_kwargs: [config])
  monkeypatch.setattr(doctor.shutil, "which", lambda _name: None)

  check = doctor._agent_installed(spec, tmp_path)

  assert check.status == "UNKNOWN"


def test_invalid_gdb_version_output_is_unknown(monkeypatch):
  import subprocess

  monkeypatch.setattr(doctor.shutil, "which", lambda _name: "/usr/bin/gdb")
  monkeypatch.setattr(
    doctor.subprocess,
    "run",
    lambda *_args, **_kwargs: subprocess.CompletedProcess(
      args=["gdb", "--version"], returncode=0, stdout="compiler build 9", stderr=""
    ),
  )

  assert doctor._check_gdb().status == "UNKNOWN"


def test_doctor_json_has_versioned_status_and_checks():
  checks = [
    doctor.Check("gdb", "PASS", "GNU gdb 16.1"),
    doctor.Check("agent:cursor", "UNKNOWN", "unsupported config"),
  ]

  data = json.loads(doctor.format_json(checks, False))

  assert data == {
    "schema": 1,
    "status": "FAIL",
    "checks": [
      {"label": "gdb", "status": "PASS", "detail": "GNU gdb 16.1"},
      {
        "label": "agent:cursor",
        "status": "UNKNOWN",
        "detail": "unsupported config",
      },
    ],
  }
