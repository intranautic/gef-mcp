"""Provision and pin a private GEF instance for owned sessions.

Standard library only. Nothing here reads or writes the user's GEF
configuration: the clone, the dependency venv, the settings file and the temp
directory all live under the managed home.
"""

from __future__ import annotations

import json
import os
import platform
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

MANAGED_HOME_ENV = "GEF_MCP_HOME"
DEFAULT_REPO_URL = "https://github.com/bata24/gef"
GEF_DEPS = ("capstone", "unicorn", "keystone-engine", "ropper")


class ProvisionError(Exception):
    """Provisioning could not produce a usable instance."""


def default_home() -> Path:
    env = os.environ.get(MANAGED_HOME_ENV)
    if env:
        return Path(env)
    xdg = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(xdg) / "gef-mcp"


@dataclass(frozen=True)
class GefInstance:
    root: Path
    repo: Path
    commit: str
    venv: Path
    python: Path
    gef_path: Path


def lock_path(home: Path) -> Path:
    return Path(home) / "gef.lock"


def read_lock(home: Path) -> dict | None:
    path = lock_path(home)
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def write_lock(home: Path, data: dict) -> None:
    home = Path(home)
    home.mkdir(parents=True, exist_ok=True)
    lock_path(home).write_text(json.dumps(data, indent=2, sort_keys=True))


def _run(runner: Callable[..., Any], cmd: list[str]) -> Any:
    return runner(cmd, capture_output=True, text=True)


def _ok(result: Any) -> bool:
    return getattr(result, "returncode", 1) == 0


def _stderr(result: Any) -> str:
    return (getattr(result, "stderr", "") or "").strip()


def _create_venv(venv: Path, python: Path, runner: Callable[..., Any]) -> dict[str, str]:
    """Create the dependency venv GEF looks for next to gef.py.

    Packages are installed one at a time: pip aborts the whole command when one
    package fails to build, and losing capstone because ropper cannot build on
    this Python would be a self-inflicted outage. A missing package is not
    fatal — GEF degrades per command, and the catalog reports which commands
    need which module.
    """
    status = {dep: "missing" for dep in GEF_DEPS}
    try:
        result = _run(runner, [sys.executable, "-m", "venv", str(venv)])
        if not _ok(result):
            return status
    except Exception:
        return status

    for dep in GEF_DEPS:
        try:
            result = _run(runner, [str(python), "-m", "pip", "install", "--quiet", dep])
            status[dep] = "ok" if _ok(result) else "missing"
        except Exception:
            status[dep] = "missing"
    return status


def ensure_instance(
    home: Path | None = None,
    *,
    repo_url: str = DEFAULT_REPO_URL,
    ref: str | None = None,
    runner: Callable[..., Any] = subprocess.run,
) -> GefInstance:
    """Clone or verify the pinned GEF instance; idempotent."""
    root = Path(home) if home is not None else default_home()
    repo = root / "gef"
    venv = repo / "venv-gef"
    python = venv / "bin" / "python"

    for name in ("init", "rc", "tmp"):
        (root / name).mkdir(parents=True, exist_ok=True)

    if not (repo / ".git").exists():
        if read_lock(root) is not None:
            raise ProvisionError(
                f"lock file {lock_path(root)} exists but {repo} is not a git checkout; "
                "remove the lock or restore the checkout"
            )
        result = _run(runner, ["git", "clone", "--quiet", repo_url, str(repo)])
        if not _ok(result):
            raise ProvisionError(f"git clone failed: {_stderr(result)}")

    if ref:
        result = _run(runner, ["git", "-C", str(repo), "checkout", "--quiet", ref])
        if not _ok(result):
            raise ProvisionError(f"git checkout {ref} failed: {_stderr(result)}")

    result = _run(runner, ["git", "-C", str(repo), "rev-parse", "HEAD"])
    if not _ok(result):
        raise ProvisionError("could not resolve the pinned commit")
    commit = (getattr(result, "stdout", "") or "").strip()

    existing = read_lock(root) or {}
    pinned = existing.get("commit")
    if pinned and pinned != commit and ref is None:
        raise ProvisionError(
            f"{repo} is at {commit} but gef.lock pins {pinned}; "
            "pass an explicit ref to move the pin instead of drifting"
        )

    deps = existing.get("deps", "unknown")
    if not python.exists() or not isinstance(deps, dict):
        deps = _create_venv(venv, python, runner)

    write_lock(root, {
        "repo_url": repo_url,
        "commit": commit,
        "fetched_at": time.time(),
        "python": platform.python_version(),
        "deps": deps,
    })

    return GefInstance(
        root=root,
        repo=repo,
        commit=commit,
        venv=venv,
        python=python,
        gef_path=repo / "gef.py",
    )


def session_env(instance: GefInstance, session_id: str) -> dict[str, str]:
    """Environment for one owned session: its own settings file and temp dir."""
    rc = instance.root / "rc" / f"{session_id}.gef.rc"
    rc.parent.mkdir(parents=True, exist_ok=True)
    if not rc.exists():
        rc.write_text("")

    tmp = instance.root / "tmp" / session_id
    tmp.mkdir(parents=True, exist_ok=True)
    os.chmod(tmp, 0o700)

    return {"GEF_RC": str(rc), "TMPDIR": str(tmp), "NO_COLOR": "1"}


def session_socket_path(instance: GefInstance, session_id: str) -> Path:
    return instance.root / "tmp" / session_id / "agent.sock"


def session_token_path(instance: GefInstance, session_id: str) -> Path:
    return instance.root / "tmp" / session_id / "agent.token"


def remove_session_files(instance: GefInstance, session_id: str) -> None:
    """Delete everything one session created, so a failure leaves no trace."""
    import shutil

    tmp = instance.root / "tmp" / session_id
    if tmp.exists():
        shutil.rmtree(tmp, ignore_errors=True)
    for path in (instance.root / "init" / f"{session_id}.gdb",
                 instance.root / "rc" / f"{session_id}.gef.rc"):
        try:
            path.unlink()
        except FileNotFoundError:
            pass


def write_session_init(instance: GefInstance, session_id: str, agent_path: Path) -> Path:
    """Write the GDB init file for one owned session and return its path.

    The init loads the managed GEF, sources the agent, starts the bridge and
    leaves the socket and token where the server expects them. The session tmp
    directory is mode 0700, so the token is unreachable by other users.
    """
    init_dir = instance.root / "init"
    init_dir.mkdir(parents=True, exist_ok=True)
    path = init_dir / f"{session_id}.gdb"
    agent_path = Path(agent_path)
    socket_path = session_socket_path(instance, session_id)
    token_path = session_token_path(instance, session_id)

    lines = [
        f"# managed GEF instance: {instance.gef_path} (commit {instance.commit})",
        "set pagination off",
        "set confirm off",
        f"python import sys; sys.path.insert(0, {str(instance.repo)!r})",
        "python from gef import *",
        "python Gef.main()",
        f"python import sys; sys.path.insert(0, {str(agent_path.parent)!r})",
        f"source {agent_path}",
        # configure our own instance before the bridge goes live, so a session
        # is never reachable half-configured
        "gef config context.enable False",
        "gef config gef.disable_color True",
        "gef config gef.always_no_pager True",
        "python from gef_mcp.agent import loader",
        f"python _gef_mcp_sock, _gef_mcp_token = loader.serve({str(socket_path)!r}, None)",
        f"python open({str(token_path)!r}, 'w').write(_gef_mcp_token)",
        f"python __import__('os').chmod({str(token_path)!r}, 0o600)",
    ]
    path.write_text("\n".join(lines) + "\n")
    return path
