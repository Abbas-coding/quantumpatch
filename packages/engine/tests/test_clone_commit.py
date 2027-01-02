"""Cloning one exact commit (a pull request's head): the scan sees that commit's files even when no branch contains
it, the commit id is checked before it reaches git's command line, and the shared cache is left alone. Real git
runs offline: a git setting sends https://github.com/ to a local folder."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from quantumpatch_engine.scanner import git_ops


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def pr_head(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    """github.com/o/r with main at "v1", and a pull request whose head ("v2") is only under refs/pull/1/head."""
    src = tmp_path / "github" / "o" / "r.git"
    src.mkdir(parents=True)
    commit = ("-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm")
    _git(src, "init", "-q", "-b", "main")
    (src / "app.py").write_text("v1\n")
    _git(src, "add", ".")
    _git(src, *commit, "v1")
    _git(src, "switch", "-q", "-c", "contributor")
    (src / "app.py").write_text("v2\n")
    _git(src, "add", ".")
    _git(src, *commit, "v2")
    head = _git(src, "rev-parse", "HEAD")
    _git(src, "update-ref", "refs/pull/1/head", head)
    _git(src, "switch", "-q", "main")
    _git(src, "branch", "-q", "-D", "contributor")           # like a fork: no branch here has the commit
    _git(src, "config", "uploadpack.allowReachableSHA1InWant", "true")   # as GitHub serves it
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", f"url.file://{tmp_path / 'github'}/.insteadof")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "https://github.com/")
    monkeypatch.setenv("CLONE_ROOT", str(tmp_path / "clones"))
    monkeypatch.setenv("QP_CLONE_CACHE", "true")
    return head


def test_checks_out_the_pull_request_head(pr_head: str) -> None:
    dest = git_ops.clone_repo_sync("https://github.com/o/r", "s1", commit=pr_head)
    assert (dest / "app.py").read_text() == "v2\n"
    assert _git(dest, "rev-parse", "HEAD") == pr_head
    assert not git_ops._cache_dir("o", "r").exists()           # the cache holds the default branch only
    default = git_ops.clone_repo_sync("https://github.com/o/r", "s2")
    assert (default / "app.py").read_text() == "v1\n"


@pytest.mark.parametrize("bad", [
    "--upload-pack=touch /tmp/pwned", "-c", "main", "HEAD~1", "abc123", "A" * 40, "a" * 39, "a" * 41,
    "a" * 40 + "\n", "",
])
def test_refuses_anything_but_a_full_commit_id(pr_head: str, bad: str, monkeypatch: pytest.MonkeyPatch) -> None:
    started: list[list[str]] = []
    monkeypatch.setattr(git_ops.subprocess, "Popen", lambda cmd, *a, **kw: started.append(cmd))
    with pytest.raises(git_ops.CloneError) as err:
        git_ops.clone_repo_sync("https://github.com/o/r", "s1", commit=bad)
    assert err.value.code == "INVALID_COMMIT" and started == []


def test_a_commit_github_doesnt_have_fails_cleanly(pr_head: str) -> None:
    with pytest.raises(git_ops.CloneError) as err:
        git_ops.clone_repo_sync("https://github.com/o/r", "s1", commit="0" * 40)
    assert err.value.code == "CLONE_FAILED" and "git fetch of" in err.value.detail
    assert not list((Path(git_ops._clone_root())).glob("s1_*"))   # nothing left behind


def test_the_size_limits_apply_before_checkout(pr_head: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(git_ops, "MAX_REPO_FILES", 0)          # the pull request's tree is "too big"
    with pytest.raises(git_ops.CloneError) as err:
        git_ops.clone_repo_sync("https://github.com/o/r", "s1", commit=pr_head)
    assert err.value.code == "REPO_TOO_LARGE"
    assert not list(Path(git_ops._clone_root()).glob("s1_*"))
