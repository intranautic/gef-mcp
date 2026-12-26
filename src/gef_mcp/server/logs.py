"""Previewable, sanitized support-ZIP exports."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

from gef_mcp.server import doctor

TOC_NAME = "gef-mcp-logs.json"
DEFAULT_MAX_BYTES = 10 * 1024 * 1024
_TRACE_TOOLS = {
  "gdb_run", "gef_run", "gef_session_open", "gef_session_attach",
  "gef_session_close", "gef_session_list", "gef_session_state",
  "gef_search_commands", "gef_command_detail", "gef_interrupt",
}
_TRACE_OUTCOMES = {"ok", "command-error", "timeout", "error", "denied", "allowed"}


def default_home() -> Path:
  env = os.environ.get("GEF_MCP_HOME")
  return Path(env) if env else Path.home() / ".local" / "share" / "gef-mcp"


def _diagnostics(home: Path) -> bytes:
  try:
    checks, ok = doctor.run_doctor(quick=True, gef_home=home)
    safe = [
      {
        "label": check.label,
        "status": check.status,
        "detail": _safe_detail(check.label, check.status, check.detail),
      }
      for check in checks
    ]
    return json.dumps(
      {"schema": 1, "status": "OK" if ok else "FAIL", "checks": safe},
      indent=2,
      sort_keys=True,
    ).encode("utf-8")
  except (OSError, ValueError, TypeError):
    # Avoid serializing exception text because it may contain local paths.
    return b'{"schema":1,"status":"UNKNOWN","checks":[]}\n'


def _safe_detail(label: str, status: str, detail: str) -> str:
  if label == "managed-gef":
    return "managed GEF provisioned" if status == "PASS" else "managed GEF not provisioned"
  if label == "agent-shim":
    return "agent shim available" if status == "PASS" else "agent shim unavailable"
  if label.startswith("agent:"):
    return status.lower().replace("-", " ")
  if label == "gdb":
    return "GDB version check passed" if status == "PASS" else "GDB version check failed"
  if label == "server-handshake":
    return "MCP handshake completed" if status == "PASS" else "MCP handshake not verified"
  if label == "capabilities":
    return "capability configuration valid" if status == "PASS" else "capability configuration invalid"
  if label == "python":
    return detail.split(" (")[0]
  if label == "mcp-sdk":
    return "official MCP SDK available" if status == "PASS" else "official MCP SDK unavailable"
  return status.lower()


def _trace_summary(path: Path) -> tuple[bytes | None, str | None]:
  """Summarize only allowlisted current-format fields from a closed trace."""
  try:
    from gef_mcp.server.trace import is_active_trace

    if path.is_symlink() or not path.is_file():
      return None, "not a regular trace file"
    if is_active_trace(path):
      return None, "active trace files are not included"
    records = []
    pending_calls: set[str] = set()
    with path.open(encoding="utf-8") as handle:
      for line in handle:
        item = json.loads(line)
        if not isinstance(item, dict) or item.get("v") != 1:
          return None, "legacy or malformed trace"
        event = item.get("event")
        if event == "call_started" and item.get("tool") in _TRACE_TOOLS:
          if not isinstance(item.get("call_id"), str):
            return None, "trace has no valid call correlation id"
          records.append({"event": "call_started", "tool": item["tool"]})
          pending_calls.add(item["call_id"])
        elif event == "call_finished" and item.get("outcome") in _TRACE_OUTCOMES:
          call_id = item.get("call_id")
          if not isinstance(call_id, str) or call_id not in pending_calls:
            return None, "trace has an unmatched call completion"
          duration = item.get("duration_ms")
          if not isinstance(duration, int):
            duration = 0
          records.append(
            {
              "event": "call_finished",
              "outcome": item["outcome"],
              "duration_ms": max(0, min(duration, 86_400_000)),
              "error_category": item.get("error_category")
              if item.get("error_category")
              in {"timeout", "connection", "permission", "invalid-input", "other"}
              else None,
            }
          )
          pending_calls.remove(call_id)
        elif event == "agent_session":
          agent = item.get("agent")
          if isinstance(agent, str) and agent in {
            "opencode", "claude-code", "codex", "antigravity-cli",
            "cursor", "gemini-cli", "claude",
          }:
            records.append({"event": event, "agent": agent})
        else:
          # Unrecognized event fields are not evidence of a current-format trace.
          return None, "legacy or unsupported trace record"
    if pending_calls:
      return None, "trace has incomplete calls and may still be active"
    return (
      json.dumps({"schema": 1, "records": records}, separators=(",", ":")).encode(),
      None,
    )
  except (OSError, UnicodeError, ValueError):
    return None, "unreadable or malformed trace"


def _collect(home: Path, include_traces: bool) -> tuple[list[tuple[str, bytes]], list[str]]:
  members = [("diagnostics.txt", _diagnostics(home))]
  skipped: list[str] = []
  if include_traces:
    directory = home / "sessions"
    try:
      paths = sorted(directory.iterdir())
    except FileNotFoundError:
      paths = []
    except OSError:
      paths = []
      skipped.append("sessions/: unavailable")
    for path in paths:
      if path.suffix != ".jsonl":
        continue
      data, reason = _trace_summary(path)
      if data is None:
        skipped.append(f"sessions/{path.name}: {reason}")
      else:
        members.append((f"sessions/{path.stem}.json", data))
  else:
    try:
      skipped.extend(
        f"sessions/{path.name}: traces excluded unless --include-traces is selected"
        for path in sorted((home / "sessions").glob("*.jsonl"))
      )
    except OSError:
      skipped.append("sessions/: unavailable")
  for relpath in ("gef/gef.lock",):
    if (home / relpath).exists():
      skipped.append(f"{relpath}: excluded from sanitized support export")
  try:
    if any((home / "tmp").glob("*/gdb.log")):
      skipped.append("tmp/*/gdb.log: excluded from sanitized support export")
  except OSError:
    skipped.append("tmp/: unavailable")
  return members, skipped


def preview_archive(
  home: Path | None = None,
  *,
  include_traces: bool = False,
  max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict:
  """Return exactly the logical members and sizes the exporter would select."""
  resolved = Path(home) if home is not None else default_home()
  members, skipped = _collect(resolved, include_traces)
  files = [{"name": name, "bytes": len(data)} for name, data in members]
  total = sum(item["bytes"] for item in files)
  if total > max_bytes:
    skipped.append(f"export exceeds size limit ({total} > {max_bytes} bytes)")
  return {
    "files": [item["name"] for item in files],
    "members": files,
    "total_bytes": total,
    "max_bytes": max_bytes,
    "skipped": skipped,
  }


def _validate_member_name(name: str) -> None:
  path = PurePosixPath(name)
  if (
    path.is_absolute()
    or not name
    or "\\" in name
    or any(part in {"", ".", ".."} for part in name.split("/"))
  ):
    raise ValueError(f"unsafe archive member name: {name!r}")


def _verify_archive(path: Path, expected: dict[str, bytes]) -> None:
  with zipfile.ZipFile(path, "r") as archive:
    names = archive.namelist()
    if len(names) != len(set(names)) or TOC_NAME not in names:
      raise ValueError("archive contains duplicate members or missing manifest")
    for name in names:
      _validate_member_name(name)
    toc = json.loads(archive.read(TOC_NAME))
    if toc.get("schema") != 1:
      raise ValueError("unsupported archive manifest")
    entries = toc.get("files")
    if not isinstance(entries, list):
      raise TypeError("invalid archive manifest")
    expected_names = set(expected)
    if {entry.get("name") for entry in entries if isinstance(entry, dict)} != expected_names:
      raise ValueError("archive manifest member list mismatch")
    for entry in entries:
      data = archive.read(entry["name"])
      if len(data) != entry["bytes"] or hashlib.sha256(data).hexdigest() != entry["sha256"]:
        raise ValueError(f"archive verification failed for {entry['name']}")


def build_archive(
  out: Path,
  home: Path | None = None,
  *,
  include_traces: bool = False,
  max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict:
  """Build and verify a bounded sanitized archive before atomically replacing out."""
  resolved = Path(home) if home is not None else default_home()
  out = Path(out)
  members, skipped = _collect(resolved, include_traces)
  for name, _data in members:
    _validate_member_name(name)
  total = sum(len(data) for _name, data in members)
  if total > max_bytes:
    raise ValueError(f"export exceeds size limit ({total} > {max_bytes} bytes)")
  expected = dict(members)
  toc = {
    "schema": 1,
    "created": datetime.now(UTC).isoformat(),
    "files": [
      {
        "name": name,
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
      }
      for name, data in members
    ],
  }
  out.parent.mkdir(parents=True, exist_ok=True)
  fd, tmp_name = tempfile.mkstemp(prefix=f".{out.name}.", suffix=".tmp", dir=out.parent)
  os.close(fd)
  tmp = Path(tmp_name)
  try:
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as archive:
      archive.writestr(TOC_NAME, json.dumps(toc, indent=2) + "\n")
      for name, data in members:
        _validate_member_name(name)
        archive.writestr(name, data)
    _verify_archive(tmp, expected)
    os.replace(tmp, out)
  finally:
    tmp.unlink(missing_ok=True)
  return {
    "archive": str(out),
    "files": [TOC_NAME] + [name for name, _data in members],
    "skipped": skipped,
  }
