import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from gef_mcp.server import provision


def make_source_repo(tmp: Path) -> Path:
    src = tmp / "src"
    src.mkdir()
    (src / "gef.py").write_text("# fake gef\n")
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@e",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@e"}
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=src, check=True, env=env)
    subprocess.run(["git", "add", "."], cwd=src, check=True, env=env)
    subprocess.run(["git", "commit", "-qm", "init"], cwd=src, check=True, env=env)
    return src


def _no_venv_runner(cmd, **kw):
    """Skip venv creation: the fake repo has no dependencies."""
    if cmd[:2] == ["git", "clone"] or cmd[0] == "git":
        return subprocess.run(cmd, **kw)
    raise AssertionError(f"unexpected command: {cmd}")


def test_ensure_instance_clones_pins_and_is_idempotent(tmp_path):
    src = make_source_repo(tmp_path)
    home = tmp_path / "home"
    first = provision.ensure_instance(home, repo_url=str(src), runner=_no_venv_runner)
    assert (first.repo / "gef.py").exists()
    assert provision.read_lock(home)["commit"] == first.commit
    second = provision.ensure_instance(home, repo_url=str(src), runner=_no_venv_runner)
    assert second.commit == first.commit and second.repo == first.repo


def test_session_env_isolates_rc_and_tmp(tmp_path):
    src = make_source_repo(tmp_path)
    home = tmp_path / "home"
    inst = provision.ensure_instance(home, repo_url=str(src), runner=_no_venv_runner)
    env = provision.session_env(inst, "s1")
    assert env["GEF_RC"] == str(home / "rc" / "s1.gef.rc")
    assert env["TMPDIR"] == str(home / "tmp" / "s1")
    assert env["NO_COLOR"] == "1"
    assert (home / "rc" / "s1.gef.rc").exists()
    assert stat.S_IMODE(os.stat(home / "tmp" / "s1").st_mode) == 0o700
    assert str(Path.home() / ".gef.rc") not in env.values()


def test_session_init_loads_managed_gef_and_agent(tmp_path):
    src = make_source_repo(tmp_path)
    home = tmp_path / "home"
    inst = provision.ensure_instance(home, repo_url=str(src), runner=_no_venv_runner)
    init = provision.write_session_init(inst, "s1", tmp_path / "agent.py")
    text = init.read_text()
    assert str(inst.gef_path) in text
    assert "from gef import *" in text and "Gef.main()" in text
    assert str(tmp_path / "agent.py") in text
    assert "gef config context.enable False" in text
    assert "gef config gef.disable_color True" in text
    assert "gef config gef.always_no_pager True" in text


def test_stale_lockfile_is_reported_not_fatal(tmp_path):
    home = tmp_path / "home"
    home.mkdir(parents=True)
    provision.write_lock(home, {"commit": "deadbeef", "repo_url": "x"})
    with pytest.raises(provision.ProvisionError) as exc:
        provision.ensure_instance(home, repo_url=str(make_source_repo(tmp_path)),
                                  runner=_no_venv_runner)
    assert "lock" in str(exc.value).lower()


def test_session_init_starts_the_agent_and_writes_a_private_token(tmp_path):
    src = make_source_repo(tmp_path)
    home = tmp_path / "home"
    inst = provision.ensure_instance(home, repo_url=str(src), runner=_no_venv_runner)
    init = provision.write_session_init(inst, "s1", tmp_path / "agent.py")
    text = init.read_text()
    assert "loader.serve" in text
    assert str(home / "tmp" / "s1" / "agent.sock") in text
    assert str(home / "tmp" / "s1" / "agent.token") in text
    assert "0o600" in text


def test_a_moved_checkout_is_reported_not_silently_repinned(tmp_path):
    src = make_source_repo(tmp_path)
    home = tmp_path / "home"
    first = provision.ensure_instance(home, repo_url=str(src), runner=_no_venv_runner)

    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@e",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@e"}
    subprocess.run(["git", "commit", "-q", "--allow-empty", "-m", "drift"],
                   cwd=first.repo, check=True, env=env)

    with pytest.raises(provision.ProvisionError) as exc:
        provision.ensure_instance(home, repo_url=str(src), runner=_no_venv_runner)
    assert "pin" in str(exc.value).lower() or "lock" in str(exc.value).lower()
    assert provision.read_lock(home)["commit"] == first.commit


def test_session_init_configures_gef_before_serving(tmp_path):
    src = make_source_repo(tmp_path)
    home = tmp_path / "home"
    inst = provision.ensure_instance(home, repo_url=str(src), runner=_no_venv_runner)
    text = provision.write_session_init(inst, "s1", tmp_path / "agent.py").read_text()
    assert text.index("gef config context.enable False") < text.index("loader.serve")


def test_session_files_can_be_removed(tmp_path):
    src = make_source_repo(tmp_path)
    home = tmp_path / "home"
    inst = provision.ensure_instance(home, repo_url=str(src), runner=_no_venv_runner)
    provision.session_env(inst, "s1")
    provision.write_session_init(inst, "s1", tmp_path / "agent.py")
    assert (home / "tmp" / "s1").exists()

    provision.remove_session_files(inst, "s1")
    assert not (home / "tmp" / "s1").exists()
    assert not (home / "init" / "s1.gdb").exists()
    assert not (home / "rc" / "s1.gef.rc").exists()


def test_dependency_install_is_per_package_and_recorded(tmp_path):
    """One unbuildable package must not cost us the others."""
    src = make_source_repo(tmp_path)
    home = tmp_path / "home"

    def runner(cmd, **kw):
        if cmd[0] == "git":
            return subprocess.run(cmd, **kw)
        if cmd[:3] == [sys.executable, "-m", "venv"]:
            venv = Path(cmd[-1])
            (venv / "bin").mkdir(parents=True, exist_ok=True)
            (venv / "bin" / "python").write_text("#!/bin/sh\n")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if "pip" in cmd:
            if "ropper" in cmd:
                return subprocess.CompletedProcess(cmd, 1, "", "AttributeError: ast.Str")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        raise AssertionError(f"unexpected command: {cmd}")

    provision.ensure_instance(home, repo_url=str(src), runner=runner)
    deps = provision.read_lock(home)["deps"]
    assert deps["capstone"] == "ok"
    assert deps["unicorn"] == "ok"
    assert deps["keystone-engine"] == "ok"
    assert deps["ropper"] == "missing"
