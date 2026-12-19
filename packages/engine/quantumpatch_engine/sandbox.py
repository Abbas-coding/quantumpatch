"""Sandbox runner: build, typecheck and test a patched repository in a locked-down container.

The verifier's own checks (syntax, re-scan) look at one file. This runs the project's toolchain over the
whole patched tree, in Docker, with no network, ever: no capabilities, no privilege escalation, a
read-only root filesystem, the code mounted read-only, an unprivileged user, memory / CPU / process
limits, a time limit and capped output. It runs on copies, never on the clone itself.

Without network many projects can't fetch their dependencies, so a check often fails for reasons that
have nothing to do with the patch. Each failing check is therefore run again on the original code
(`git archive HEAD`): failing there too makes it *inconclusive*; passing there means the patch broke
it (*failed*). Only a regression fails a patch.

Checks (offline-capable toolchains): Python `compileall`, Go `build` / `vet` / `test` (useful with
vendored or standard-library-only modules) and `node --check` on changed JavaScript files. Maven,
Gradle, .NET and npm need the network for dependencies and are not run.
"""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import tarfile
import tempfile
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path

PYTHON_IMAGE = os.environ.get("QP_SANDBOX_PYTHON_IMAGE", "python:3.12-slim")
GO_IMAGE = os.environ.get("QP_SANDBOX_GO_IMAGE", "golang:1.23")
NODE_IMAGE = os.environ.get("QP_SANDBOX_NODE_IMAGE", "node:22-slim")
DEFAULT_TIMEOUT_S = 300
OUTPUT_CAP = 20_000          # characters of output kept per run (the tail, where errors are)
_COPY_IGNORE = shutil.ignore_patterns(".git", "node_modules", "__pycache__", ".venv", "venv", ".tox")


@dataclass(frozen=True)
class SandboxCheck:
    name: str                       # "go-build"
    kind: str                       # "build" | "typecheck" | "test"
    image: str
    command: tuple[str, ...]
    workdir: str = "."              # relative to the repository root (a Go module may live in a subfolder)
    env: tuple[tuple[str, str], ...] = ()


@dataclass
class CheckRun:
    check: str
    kind: str
    status: str                     # "passed" | "failed" (the patch broke it) | "inconclusive"
    exit_code: int | None
    output: str = ""                # tail of the patched run's output
    baseline_exit_code: int | None = None
    duration_s: float = 0.0


@dataclass
class SandboxReport:
    status: str                     # "passed" | "failed" | "inconclusive" | "unavailable"
    reason: str = ""
    checks: list[CheckRun] = field(default_factory=list)

    @property
    def regressions(self) -> list[CheckRun]:
        return [c for c in self.checks if c.status == "failed"]

    def to_dict(self) -> dict:
        return asdict(self)


# A runner executes one check in a directory and returns (exit code or None on timeout, output).
Runner = Callable[[SandboxCheck, Path, int], tuple[int | None, str]]


# ----------------------------------------------------------------------------- docker

def docker_available() -> tuple[bool, str]:
    """Whether a Docker daemon answers (the CLI alone isn't enough)."""
    if shutil.which("docker") is None:
        return False, "docker is not installed"
    try:
        proc = subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"], capture_output=True,
                              text=True, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"docker did not answer ({type(exc).__name__})"
    if proc.returncode != 0:
        return False, "the Docker daemon is not running or not reachable"
    return True, f"docker {proc.stdout.strip()}"


def docker_command(check: SandboxCheck, root: Path, name: str) -> list[str]:
    """The locked-down `docker run` for one check (exposed for review and tests)."""
    env = [("HOME", "/tmp"), *check.env]
    return [
        "docker", "run", "--rm", "--name", name,
        "--network", "none",                              # never any network
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--read-only", "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=1g",
        "--user", "65534:65534",                          # nobody
        "--memory", "1g", "--memory-swap", "1g", "--cpus", "1",
        "--pids-limit", "256", "--ulimit", "nofile=1024:1024",
        "--volume", f"{root}:/src:ro",                    # the copy, read-only
        "--workdir", "/src" if check.workdir in {"", "."} else f"/src/{check.workdir}",
        *[a for k, v in env for a in ("--env", f"{k}={v}")],
        "--pull", "missing",
        check.image, *check.command,
    ]


def docker_runner(check: SandboxCheck, root: Path, timeout_s: int) -> tuple[int | None, str]:
    name = f"qp-sandbox-{uuid.uuid4().hex[:12]}"
    try:
        proc = subprocess.run(docker_command(check, root, name), capture_output=True, text=True,
                              timeout=timeout_s, errors="replace", check=False)
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "kill", name], capture_output=True, timeout=30, check=False)
        return None, f"timed out after {timeout_s}s"
    return proc.returncode, (proc.stdout + proc.stderr)[-OUTPUT_CAP:]


# ----------------------------------------------------------------------------- planning

def plan_checks(root: Path, changed: list[str]) -> list[SandboxCheck]:
    """The checks for the languages of the changed files."""
    exts = {Path(f).suffix.lower() for f in changed}
    checks: list[SandboxCheck] = []
    if ".py" in exts:
        checks.append(SandboxCheck(
            "python-compile", "build", PYTHON_IMAGE,
            ("python", "-m", "compileall", "-q", "-x", r"(^|/)\.[^/.]", "."),  # skip .git, .venv, not ./
            env=(("PYTHONPYCACHEPREFIX", "/tmp/pycache"),)))
    if ".go" in exts:
        go_env = (("GOFLAGS", "-buildvcs=false"), ("GOPROXY", "off"), ("GOTOOLCHAIN", "local"),
                  ("GOCACHE", "/tmp/go-cache"), ("GOPATH", "/tmp/go"), ("CGO_ENABLED", "0"))
        modules = sorted({_go_module(root, f) for f in changed if f.endswith(".go")} - {None})
        for mod in modules:
            suffix = "" if mod == "." else f" ({mod})"
            checks += [
                SandboxCheck(f"go-build{suffix}", "build", GO_IMAGE, ("go", "build", "./..."), mod, go_env),
                SandboxCheck(f"go-vet{suffix}", "typecheck", GO_IMAGE, ("go", "vet", "./..."), mod, go_env),
                SandboxCheck(f"go-test{suffix}", "test", GO_IMAGE, ("go", "test", "-count=1", "./..."), mod, go_env),
            ]
    js = [f for f in changed if Path(f).suffix.lower() in {".js", ".cjs", ".mjs"}]
    if js:
        script = 'for f in "$@"; do node --check "$f" || exit 1; done'
        checks.append(SandboxCheck("node-check", "build", NODE_IMAGE, ("sh", "-c", script, "node-check", *js)))
    return checks


def _go_module(root: Path, rel: str) -> str | None:
    """The folder (relative to root) of the go.mod that owns `rel`."""
    cur = (root / rel).parent
    while True:
        if (cur / "go.mod").is_file():
            return cur.relative_to(root).as_posix() or "."
        if cur == root or root not in cur.parents:
            return None
        cur = cur.parent


# ----------------------------------------------------------------------------- copies

def _patched_copy(repo_root: Path, dest: Path) -> None:
    shutil.copytree(repo_root, dest, ignore=_COPY_IGNORE, symlinks=True)


def _baseline_copy(repo_root: Path, dest: Path, ref: str) -> bool:
    """The repository at `ref` (default HEAD), from `git archive`: False when it isn't a git repository."""
    if not hasattr(tarfile, "data_filter"):
        return False  # Python < 3.11.4 can't extract safely: no baseline rather than an unsafe one
    try:
        proc = subprocess.run(["git", "-C", str(repo_root), "archive", "--format=tar", ref], capture_output=True,
                              timeout=120, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    if proc.returncode != 0:
        return False
    dest.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(proc.stdout)) as tar:
        tar.extractall(dest, filter="data")  # no links outside, no device files, no absolute paths
    return True


def _world_readable(root: Path) -> None:
    """The container runs as nobody: let it read (never write) the copy."""
    for dirpath, dirnames, filenames in os.walk(root):
        os.chmod(dirpath, 0o755)
        for name in filenames:
            p = os.path.join(dirpath, name)
            if not os.path.islink(p):
                os.chmod(p, os.stat(p).st_mode | 0o444)


# ----------------------------------------------------------------------------- run

def run_sandbox(repo_root: str | Path, changed: list[str] | None = None, *, runner: Runner | None = None,
                timeout_s: int = DEFAULT_TIMEOUT_S, baseline_ref: str = "HEAD") -> SandboxReport:
    """Build / typecheck / test the patched repository in the sandbox, comparing failures with the original.

    `changed` lists the patched files (default: what `git status` shows as modified). Returns status
    "unavailable" (no Docker), "inconclusive" (no check could tell), "failed" (a check that passes on the
    original fails on the patch) or "passed".
    """
    from quantumpatch_engine.verifier import (
        changed_files,  # the verifier imports the scanner; keep this light
    )

    root = Path(repo_root).resolve()
    if runner is None:
        ok, why = docker_available()
        if not ok:
            return SandboxReport("unavailable", why)
        runner = docker_runner
    changed = changed if changed is not None else changed_files(root)
    checks = plan_checks(root, changed)
    if not checks:
        return SandboxReport("inconclusive", "no sandbox checks for the changed files' languages")

    with tempfile.TemporaryDirectory(prefix="qp-sandbox-") as tmp:
        patched, baseline = Path(tmp) / "patched", Path(tmp) / "baseline"
        _patched_copy(root, patched)
        has_baseline = _baseline_copy(root, baseline, baseline_ref)
        _world_readable(Path(tmp))
        os.chmod(tmp, 0o755)
        runs: list[CheckRun] = []
        for check in checks:
            start = time.monotonic()
            code, out = runner(check, patched, timeout_s)
            run = CheckRun(check.name, check.kind, "passed" if code == 0 else "inconclusive", code, out[-OUTPUT_CAP:])
            if code != 0:
                if has_baseline:
                    base_code, _ = runner(check, baseline, timeout_s)
                    run.baseline_exit_code = base_code
                    if base_code == 0:
                        run.status = "failed"  # passed before the patch, fails after it
                elif any(f in out for f in changed):
                    run.status = "failed"  # no original to compare with, but the errors name a patched file
            run.duration_s = round(time.monotonic() - start, 2)
            runs.append(run)

    failed = [r for r in runs if r.status == "failed"]
    passed = [r for r in runs if r.status == "passed"]
    if failed:
        names = ", ".join(r.check for r in failed)
        return SandboxReport("failed", f"the patch breaks {names}", runs)
    if passed:
        unsure = [r.check for r in runs if r.status != "passed"]
        note = f" ({', '.join(unsure)} inconclusive: they fail on the original code too)" if unsure else ""
        return SandboxReport("passed", f"{len(passed)} of {len(runs)} checks passed{note}", runs)
    return SandboxReport("inconclusive", "every check also fails on the original code (dependencies "
                                          "unavailable offline?)", runs)


__all__ = ["CheckRun", "SandboxCheck", "SandboxReport", "docker_available", "docker_command", "plan_checks",
           "run_sandbox"]
