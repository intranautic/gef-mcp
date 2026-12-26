"""Session state snapshot for the agent. Standard library only.

Every read is defensive: GEF is not modified by us, and a remote session may be
running a revision whose helpers differ from the ones we know about.
"""

from __future__ import annotations

import platform
from typing import Any

_MODE_ORDER = (
  ("is_qemu_system", "qemu-system"),
  ("is_kgdb", "kgdb"),
  ("is_vmware", "vmware"),
  ("is_wine", "wine"),
  ("is_remote_debug", "qemu-user"),
)


def _call(obj: Any, name: str, default: Any = None) -> Any:
  fn = getattr(obj, name, None)
  if fn is None:
    return default
  try:
    return fn()
  except Exception:
    return default


def _mode(gef_mod: Any, pid: Any) -> str:
  if gef_mod is None:
    return "unknown"
  available = False
  for name, label in _MODE_ORDER:
    fn = getattr(gef_mod, name, None)
    if fn is None:
      continue
    available = True
    try:
      if fn():
        return label
    except Exception:
      continue
  if not available:
    return "unknown"
  return "userspace" if pid else "none"


def _breakpoints(gdb_mod: Any) -> list[dict]:
  out: list[dict] = []
  try:
    for bp in gdb_mod.breakpoints() or ():
      out.append(
        {
          "number": getattr(bp, "number", None),
          "location": str(getattr(bp, "location", "") or ""),
          "enabled": bool(getattr(bp, "enabled", True)),
        }
      )
  except Exception:
    return []
  return out


def snapshot(gdb_mod: Any, gef_mod: Any | None) -> dict:
  pid = None
  threads = 0
  inferior_running = False
  try:
    inferior = gdb_mod.selected_inferior()
    pid = getattr(inferior, "pid", None)
    thread_objs = inferior.threads() or ()
    threads = len(thread_objs)
    # A free-running inferior (continue without a stop) is invisible in
    # target_present; ask each thread for its running state when gdb
    # exposes it, and report False honestly when it does not.
    inferior_running = any(_call(t, "is_running", False) for t in thread_objs)
  except Exception:
    pass

  thread_readable = False
  try:
    gdb_mod.selected_thread()
    thread_readable = True
  except Exception:
    pass

  try:
    inferiors = len(gdb_mod.inferiors() or ())
  except Exception:
    inferiors = 0

  objfiles = _call(gdb_mod, "objfiles", ()) or ()

  mode = _mode(gef_mod, pid)
  arch = _call(gef_mod, "get_arch") if gef_mod is not None else None
  if arch is not None:
    arch = str(arch)

  kernel = bool(_call(gef_mod, "is_in_kernel", False)) if gef_mod is not None else False
  target_present = bool(pid) and mode != "none"
  # A file can be loaded with no process behind it; report that distinctly
  # so "loaded, not started" never reads as "no target at all".
  executable_loaded = bool(objfiles) or bool(inferiors)

  return {
    "gdb_version": getattr(gdb_mod, "VERSION", None),
    "python_version": platform.python_version(),
    "gef_path": getattr(gef_mod, "GEF_FILEPATH", None) if gef_mod is not None else None,
    "gef_rc": getattr(gef_mod, "GEF_RC", None) if gef_mod is not None else None,
    "gef_temp_dir": getattr(gef_mod, "GEF_TEMP_DIR", None)
    if gef_mod is not None
    else None,
    "mode": mode,
    "arch": arch,
    # `running` answers GEF's own question — is there a target to debug —
    # while `executing` says whether it is currently running. The loader
    # fills `executing` in from the event stream, and `inferior_running`
    # reports whether a thread of the target is actually executing.
    "running": target_present,
    "target_present": target_present,
    "inferior_running": inferior_running,
    "executable_loaded": executable_loaded,
    "executing": False,
    "kernel": kernel,
    "pid": pid,
    "threads": threads,
    "inferiors": inferiors,
    "breakpoints": _breakpoints(gdb_mod),
  }
