"""Guarded shallow clone + GitHub HTTPS URL validator + path jail."""

from __future__ import annotations

import asyncio
import base64
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
from pathlib import Path

MAX_REPO_SIZE_MB = float(os.getenv("MAX_REPO_SIZE_MB", "50"))  # checked-out working tree (what we scan)
MAX_CLONE_TOTAL_MB = float(os.getenv("MAX_CLONE_TOTAL_MB", "150"))  # hard bound incl. .git pack
CLONE_TIMEOUT_S = int(os.getenv("CLONE_TIMEOUT_S", "90"))
CACHED_CLONE_TIMEOUT_S = int(os.getenv("CACHED_CLONE_TIMEOUT_S", "20"))

# A full commit id (SHA-1, or SHA-256 repositories), and nothing else: it goes on git's command line, where a value
# starting with "-" would be read as an option.
_COMMIT = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")

_GITHUB_URL = re.compile(
    r"^https://github\.com/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)


def _clone_root() -> Path:
    raw = (
        os.getenv("CLONE_ROOT")
        or os.getenv("TMP_REPOS_DIR")
        or str(Path(tempfile.gettempdir()) / "quantumpatch_repos")
    )
    return Path(raw).resolve()


CLONE_ROOT = _clone_root()
CACHE_ROOT = CLONE_ROOT / "_cache"


class CloneError(Exception):
    """Raised with an API-friendly code: INVALID_REPO_URL | INVALID_COMMIT | CLONE_FAILED | REPO_TOO_LARGE."""

    def __init__(self, detail: str, code: str) -> None:
        super().__init__(detail)
        self.detail = detail
        self.code = code


def validate_github_repo_url(repo_url: str) -> str:
    """Validate and normalize a GitHub HTTPS URL, rejecting local paths & unsafe schemes."""
    cleaned = repo_url.strip()
    m = _GITHUB_URL.match(cleaned)
    if not m:
        raise ValueError(
            "Invalid repository URL. Only https://github.com/<owner>/<repo> URLs are permitted."
        )
    owner, repo = m.group("owner"), m.group("repo")
    if owner in (".", "..") or repo in (".", ".."):
        raise ValueError("Invalid repository owner or name.")
    return f"https://github.com/{owner}/{repo}"


def parse_github_url(repo_url: str) -> tuple[str, str]:
    """Return (owner, repo) for https://github.com/owner/repo[.git]; raises CloneError."""
    m = _GITHUB_URL.match(repo_url.strip())
    if not m or m.group("owner") in {".", ".."} or m.group("repo") in {".", ".."}:
        raise CloneError("Only https://github.com/<owner>/<repo> URLs are supported", "INVALID_REPO_URL")
    return m.group("owner"), m.group("repo")


def safe_path(root: str | Path, relative: str | Path) -> Path:
    """Resolve `relative` inside `root`; raise ValueError if it escapes the jail."""
    root_p = Path(root).resolve()
    target = (root_p / relative).resolve()
    if target != root_p and root_p not in target.parents:
        raise ValueError(f"Path escapes repository jail: {relative}")
    return target


def dir_size_mb(path: Path) -> float:
    total = 0
    for p in path.rglob("*"):
        try:
            if p.is_file() and not p.is_symlink():
                total += p.stat().st_size
        except OSError:
            continue
    return total / (1024 * 1024)


def working_tree_size_mb(path: Path) -> float:
    """Size of the checked-out files only, excluding the top-level .git directory."""
    total = 0
    for p in path.rglob("*"):
        try:
            rel = p.relative_to(path).parts
            if rel and rel[0] == ".git":
                continue
            if p.is_file() and not p.is_symlink():
                total += p.stat().st_size
        except (OSError, ValueError):
            continue
    return total / (1024 * 1024)


def _on_rm_error(func, path, _exc):  # git pack files are read-only on Windows
    os.chmod(path, stat.S_IWRITE)
    func(path)


def remove_clone(path: str | Path) -> None:
    p = Path(path).resolve()
    clone_root = _clone_root()
    if p.exists() and clone_root in p.parents:
        shutil.rmtree(p, onerror=_on_rm_error)


def _cache_dir(owner: str, repo: str) -> Path:
    return safe_path(_clone_root() / "_cache", f"{owner}/{repo}".lower())


# Programs git would run to ask for a password. An editor's terminal (VS Code) sets GIT_ASKPASS to one that answers
# with the user's own GitHub login; SSH settings could do the same through an ssh-agent.
_PROMPT_VARS = ("GIT_ASKPASS", "SSH_ASKPASS", "GIT_SSH", "GIT_SSH_COMMAND")


def _git_env(token: str | None = None) -> dict[str, str]:
    """Environment for the git commands of one clone. Git may use only what QuantumPatch gives it: never the server
    machine's own GitHub access (a credential helper such as `store`, a password prompt program, or a global
    `url.<...>.insteadOf` rule pointing at SSH), which would let any scan read every private repository that
    machine's account can. So the global and system git config files are skipped (set anything the clones need with
    GIT_CONFIG_COUNT/KEY/VALUE variables, which still apply) and credential helpers are switched off.

    `token` goes to github.com as an HTTP header, for this one command only: nothing goes into the clone address, the
    command line or .git/config, where logs, error messages or a later step could show it. (The way actions/checkout
    does it.)"""
    env = {k: v for k, v in os.environ.items() if k not in _PROMPT_VARS}
    env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1", "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull})
    settings = [("credential.helper", "")]   # an empty value clears the helpers configured anywhere else
    if token:
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        settings.append(("http.https://github.com/.extraheader", f"Authorization: basic {basic}"))
    count = int(env.get("GIT_CONFIG_COUNT", "0") or 0)
    for i, (key, value) in enumerate(settings, start=count):
        env[f"GIT_CONFIG_KEY_{i}"], env[f"GIT_CONFIG_VALUE_{i}"] = key, value
    env["GIT_CONFIG_COUNT"] = str(count + len(settings))
    return env


def _git_fetch_commit(url: str, commit: str, dest: Path, timeout: int, env: dict[str, str]) -> str | None:
    """Download just one commit (e.g. a pull request's head, which may not be on any branch of the repository) and
    check it out. GitHub serves any commit reachable from its refs, pull requests included."""
    deadline = time.monotonic() + timeout
    dest.mkdir(parents=True)
    for cmd in (["init", "-q"], ["remote", "add", "origin", url]):
        if subprocess.run([*_GIT, "-C", str(dest), *cmd], capture_output=True, env=env, timeout=30).returncode != 0:
            return f"git {cmd[0]} failed"
    error = _git_within_limits([*_GIT, "-C", str(dest), "fetch", "--depth", "1", "--no-tags", "origin", commit],
                               dest, deadline, env)
    if error is not None:
        return f"git fetch timed out after {timeout}s" if error == "timeout" else f"git fetch of {commit} failed: {error}"
    _check_tree_size(dest, env, deadline, commit)
    error = _git_within_limits([*_GIT, "-C", str(dest), "checkout", "--force", "--quiet", commit], dest, deadline, env)
    if error is not None:
        return f"git checkout timed out after {timeout}s" if error == "timeout" else f"git checkout failed: {error}"
    return None


def _git_clone(owner: str, repo: str, dest: Path, timeout: int, token: str | None = None,
               commit: str | None = None) -> str | None:
    """Run the shallow clone (of the default branch, or of `commit`); return an error message or None on success."""
    env = _git_env(token)
    if commit:
        return _git_fetch_commit(f"https://github.com/{owner}/{repo}.git", commit, dest, timeout, env)
    deadline = time.monotonic() + timeout
    error = _git_within_limits([
        *_GIT, "clone", "--no-checkout", "--depth", "1", "--single-branch", "--no-tags",
        f"https://github.com/{owner}/{repo}.git", str(dest),
    ], dest, deadline, env)
    if error is not None:
        return f"git clone timed out after {timeout}s" if error == "timeout" else f"git clone failed: {error}"
    if subprocess.run([*_GIT, "-C", str(dest), "rev-parse", "--verify", "-q", "HEAD"], capture_output=True,
                      env=env, timeout=30).returncode != 0:
        return None   # an empty repository has nothing to check out
    _check_tree_size(dest, env, deadline)
    error = _git_within_limits([*_GIT, "-C", str(dest), "checkout", "--force", "--quiet", "HEAD"], dest, deadline, env)
    if error is not None:
        return f"git clone timed out after {timeout}s" if error == "timeout" else f"git checkout failed: {error}"
    return None


_GIT = ("git", "-c", "core.symlinks=false", "-c", "core.longpaths=true")
MAX_REPO_FILES = 200_000


def _too_large(what: str) -> CloneError:
    return CloneError(f"Repository is too large: {what} (limits {MAX_REPO_SIZE_MB:.0f} MB checked out / "
                      f"{MAX_CLONE_TOTAL_MB:.0f} MB with history / {MAX_REPO_FILES} files)", "REPO_TOO_LARGE")


def _git_within_limits(cmd: list[str], dest: Path, deadline: float, env: dict[str, str]) -> str | None:
    """Run git while watching how much it writes to `dest`, and stop it above the limit: checking only afterwards
    would let one repository fill the disk. Returns an error message, "timeout", or None."""
    with tempfile.TemporaryFile() as err:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=err, env=env)
        try:
            pause = 0.05
            while proc.poll() is None:
                if time.monotonic() > deadline:
                    return "timeout"
                if pause >= 0.5 and dir_size_mb(dest) > MAX_CLONE_TOTAL_MB:
                    raise _too_large(f"more than {MAX_CLONE_TOTAL_MB:.0f} MB to download")
                time.sleep(pause)
                pause = min(0.5, pause * 1.5)
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
        if proc.returncode == 0:
            return None
        err.seek(0)
        lines = err.read(65_536).decode("utf-8", "replace").strip().splitlines()
        return lines[-1] if lines else "unknown error"


def _check_tree_size(dest: Path, env: dict[str, str], deadline: float, rev: str = "HEAD") -> None:
    """Refuse a tree above the limits before it is checked out. A few kilobytes of git objects can describe
    millions of files or terabytes of content, because identical blobs and folders are stored once."""
    proc = subprocess.Popen([*_GIT, "-C", str(dest), "ls-tree", "-r", "-l", "--full-tree", rev], env=env,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    size = files = 0
    try:
        assert proc.stdout is not None
        for line in proc.stdout:   # <mode> <type> <object> <size>\t<path>
            files += 1
            field = line.split(b"\t", 1)[0].split()[-1]
            size += int(field) if field.isdigit() else 0
            if files > MAX_REPO_FILES:
                raise _too_large(f"more than {MAX_REPO_FILES} files")
            if size > MAX_REPO_SIZE_MB * 1024 * 1024:
                raise _too_large(f"more than {MAX_REPO_SIZE_MB:.0f} MB checked out")
            if time.monotonic() > deadline:
                raise CloneError("Reading the repository's file list took too long", "CLONE_FAILED")
    finally:
        proc.kill()
        proc.wait()


def clone_repo_sync(repo_url: str, scan_id: str, token: str | None = None, commit: str | None = None) -> Path:
    """Shallow clone with an offline-safe fallback. `token` (a GitHub token that may read the repository) makes
    private repositories possible; `commit` (a full commit id) checks out that commit instead of the default branch.
    Either way, the shared cache is neither used nor filled."""
    owner, repo = parse_github_url(repo_url)
    if commit is not None and not _COMMIT.fullmatch(commit):
        raise CloneError("Invalid commit id: expected 40 or 64 lowercase hexadecimal characters", "INVALID_COMMIT")
    clone_root = _clone_root()
    clone_root.mkdir(parents=True, exist_ok=True)
    dest = safe_path(clone_root, f"{scan_id}_{owner}_{repo}")
    cache = _cache_dir(owner, repo)
    # Off unless asked for (offline demos): otherwise a repository that was deleted or made private since would
    # still be scanned, from a copy that anyone's earlier scan left here.
    use_cache = not token and not commit and os.getenv("QP_CLONE_CACHE", "false").strip().lower() in {"1", "true", "yes", "on"}
    has_cache = use_cache and (cache / ".git").is_dir()
    remove_clone(dest)

    try:
        err = _git_clone(owner, repo, dest, CACHED_CLONE_TIMEOUT_S if has_cache else CLONE_TIMEOUT_S, token, commit)
    except CloneError:
        remove_clone(dest)
        raise
    if err is None:
        size = working_tree_size_mb(dest)
        total = dir_size_mb(dest)
        if size > MAX_REPO_SIZE_MB or total > MAX_CLONE_TOTAL_MB:
            remove_clone(dest)
            raise CloneError(
                f"Repository is {size:.1f} MB checked out / {total:.1f} MB with history "
                f"(limits {MAX_REPO_SIZE_MB:.0f} MB / {MAX_CLONE_TOTAL_MB:.0f} MB)", "REPO_TOO_LARGE"
            )
        try:  # refresh cache from the pristine clone (before any fix touches it)
            if use_cache:
                cache.parent.mkdir(parents=True, exist_ok=True)
                fresh = cache.with_name(f"{cache.name}.{scan_id}.new")
                old = cache.with_name(f"{cache.name}.{scan_id}.old")
                try:   # complete before it gets the name others read, and never two writers in one folder
                    shutil.copytree(dest, fresh)
                    if cache.exists():
                        cache.rename(old)
                    fresh.rename(cache)
                finally:
                    remove_clone(fresh)
                    remove_clone(old)
        except OSError:
            pass
        clone_repo_sync.last_source = "network"
        return dest

    remove_clone(dest)
    if has_cache:
        shutil.copytree(cache, dest)
        clone_repo_sync.last_source = "cache"
        return dest
    raise CloneError(err, "CLONE_FAILED")


clone_repo_sync.last_source = "network"


async def clone_repo(repo_url: str, scan_id: str, token: str | None = None, commit: str | None = None) -> Path:
    """Async wrapper: shallow-clone into clone_root/<scan_id>_<owner>_<repo>; returns local path."""
    return await asyncio.to_thread(clone_repo_sync, repo_url, scan_id, token, commit)
