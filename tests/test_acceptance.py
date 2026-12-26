import hashlib
import json
import os
import zipfile
from pathlib import Path

import pytest

from gef_mcp.server.sessions import SessionManager
from gef_mcp.server.tools.meta import Tools


def test_diagnostics_json_text_agree_and_support_export_is_sanitized(tmp_path, monkeypatch):
  from gef_mcp.server import doctor
  from gef_mcp.server.logs import build_archive, preview_archive
  from gef_mcp.server.trace import Trace

  home = tmp_path / "home"
  monkeypatch.setenv("GEF_MCP_HOME", str(home))
  trace = Trace(home=home, enabled=True)
  trace.call_started("caller-private-id", "gef_run", "SYNTHETIC_ARGUMENT_SECRET")
  trace.call_finished(
    "caller-private-id", "error", 5, "SYNTHETIC_ERROR_SECRET /private/path"
  )
  trace.close()

  checks, ok = doctor.run_doctor(quick=True, gef_home=home, home=tmp_path)
  payload = json.loads(doctor.format_json(checks, ok))
  assert payload["schema"] == 1
  assert payload["status"] == ("OK" if ok else "FAIL")
  assert payload["checks"] == [
    {"label": c.label, "status": c.status, "detail": c.detail} for c in checks
  ]

  preview = preview_archive(home=home, include_traces=True)
  assert "diagnostics.txt" in preview["files"]
  assert any(name.startswith("sessions/") for name in preview["files"])
  archive_path = tmp_path / "support.zip"
  result = build_archive(archive_path, home=home, include_traces=True)
  assert result["files"][1:] == preview["files"]
  with zipfile.ZipFile(archive_path) as archive:
    all_content = b"".join(archive.read(name) for name in archive.namelist())
  for sentinel in (
    b"SYNTHETIC_ARGUMENT_SECRET",
    b"SYNTHETIC_ERROR_SECRET",
    b"caller-private-id",
    b"/private/path",
  ):
    assert sentinel not in all_content


def digest(path: Path):
  if not path.exists():
    return None
  if path.is_file():
    return hashlib.sha256(path.read_bytes()).hexdigest()
  h = hashlib.sha256()
  for item in sorted(path.rglob("*")):
    if item.is_file():
      h.update(str(item.relative_to(path)).encode())
      h.update(item.read_bytes())
  return h.hexdigest()


@pytest.mark.integration
def test_owned_session_can_start_and_step():
  # regression: owned GDBs launched by the manager aborted every resume
  # command ("Command aborted.") even with process-control granted
  from gef_mcp.server import policy

  mgr = SessionManager(
    agent_path=Path("src/gef_mcp_agent.py").resolve(),
    capabilities=frozenset(policy.OWNED_CAPABILITIES),
  )
  tools = Tools(mgr)
  try:
    tools.session_open(program="/bin/true")

    started = tools.gdb_run("starti", allow_mutation=True)
    assert started["data"]["ok"] is True, started["data"]

    def rip() -> str:
      out = tools.gdb_run("info registers rip")
      assert out["data"]["ok"] is True
      return out["data"]["output"]

    before = rip()
    stepped = tools.gdb_run("stepi", allow_mutation=True)
    assert stepped["data"]["ok"] is True, stepped["data"]
    assert rip() != before
  finally:
    mgr.close_all()


@pytest.mark.integration
def test_owned_session_end_to_end_and_user_config_untouched():
  watched = [
    Path.home() / ".gdbinit",
    Path.home() / ".gef.rc",
    Path.home() / ".gef",
    Path("/tmp/gef"),
  ]
  before = {str(p): digest(p) for p in watched}

  home = os.environ.get("GEF_MCP_TEST_HOME")
  mgr = SessionManager(
    home=Path(home) if home else None, agent_path=Path("src/gef_mcp_agent.py").resolve()
  )
  tools = Tools(mgr)
  try:
    opened = tools.session_open(program="/bin/true")
    assert opened["data"]["kind"] == "owned"

    state = tools.session_state()
    assert state["session"]["gdb_version"]
    assert state["session"]["mode"] in {"userspace", "none", "unknown"}

    # A command that needs no target is findable...
    found = tools.search_commands("checksec", limit=5)
    assert any(r["name"] == "checksec" for r in found["data"]["results"])

    # ...and the state filter really hides what cannot run yet.
    heap = tools.search_commands("heap chunks", limit=5)
    assert not any(r["name"] == "heap chunks" for r in heap["data"]["results"])

    detail = tools.command_detail("heap chunks")
    assert detail["data"]["preconditions"]["requires_running"] is True

    out = tools.gef_run("gef help -n")
    assert out["data"]["ok"] is True and out["data"]["bytes"] > 0

    denied = tools.gef_run("patch")
    assert denied["data"]["error"]["code"] == "mutate-target"
  finally:
    mgr.close_all()

  after = {str(p): digest(p) for p in watched}
  assert before == after, "owned session touched the user's GEF configuration"
