"""Cloning private repositories: the token reaches git only as an HTTP header for github.com, set through the
environment of the git commands; it is never in their command line, in the clone's .git/config, or in the shared
cache. Real `git clone`s run offline: a git setting sends https://github.com/ to a local folder."""

from __future__ import annotations

import base64
import subprocess
from pathlib import Path

import pytest

from quantumpatch_engine.scanner import git_ops

TOKEN = "ghs_secret_installation_token"


@pytest.fixture
def github(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[tuple[list[str], dict[str, str]]]:
    """A local stand-in for github.com/o/r, a fresh clone root, and a record of every git command started."""
    src = tmp_path / "github" / "o" / "r.git"
    src.mkdir(parents=True)
    run = lambda *a: subprocess.run(["git", *a], cwd=src, check=True, capture_output=True)  # noqa: E731
    run("init", "-q")
    (src / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    run("add", ".")
    run("-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "x")
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", f"url.file://{tmp_path / 'github'}/.insteadof")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "https://github.com/")
    monkeypatch.setenv("CLONE_ROOT", str(tmp_path / "clones"))
    monkeypatch.setenv("QP_CLONE_CACHE", "true")

    started: list[tuple[list[str], dict[str, str]]] = []
    real = subprocess.Popen

    def spy(cmd, *a, **kw):
        started.append((list(cmd), dict(kw.get("env") or {})))
        return real(cmd, *a, **kw)

    monkeypatch.setattr(git_ops.subprocess, "Popen", spy)
    return started


def test_token_goes_only_into_a_github_header(github, tmp_path: Path) -> None:
    dest = git_ops.clone_repo_sync("https://github.com/o/r", "s1", token=TOKEN)
    assert (dest / "app.py").is_file()
    header = f"Authorization: basic {base64.b64encode(f'x-access-token:{TOKEN}'.encode()).decode()}"
    clone_cmd, env = next((cmd, env) for cmd, env in github if "clone" in cmd)
    # added after the settings already in the environment, scoped to github.com
    assert env["GIT_CONFIG_COUNT"] == "2"
    assert env["GIT_CONFIG_KEY_1"] == "http.https://github.com/.extraheader"
    assert env["GIT_CONFIG_VALUE_1"] == header
    assert env["GIT_CONFIG_KEY_0"].startswith("url.file://")       # the existing setting is kept
    for cmd, _ in github:
        assert not any(TOKEN in part or "x-access-token" in part for part in cmd)
    assert "https://github.com/o/r.git" in clone_cmd
    for path in dest.joinpath(".git").rglob("*"):                  # nothing of it stored in the clone
        if path.is_file():
            data = path.read_bytes()
            assert TOKEN.encode() not in data and header.encode() not in data


def test_private_clones_skip_the_shared_cache(github, tmp_path: Path) -> None:
    git_ops.clone_repo_sync("https://github.com/o/r", "s1", token=TOKEN)
    assert not git_ops._cache_dir("o", "r").exists()
    git_ops.clone_repo_sync("https://github.com/o/r", "s2")        # public: the cache works as before
    assert (git_ops._cache_dir("o", "r") / "app.py").is_file()
    # ...and a private clone that fails doesn't fall back to that cached copy
    with pytest.raises(git_ops.CloneError):
        git_ops.clone_repo_sync("https://github.com/o/gone", "s3", token=TOKEN)


def test_no_token_no_header(github) -> None:
    git_ops.clone_repo_sync("https://github.com/o/r", "s1")
    for _, env in github:
        assert not any("extraheader" in v for v in env.values())
        assert env.get("GIT_CONFIG_COUNT") == "1"
