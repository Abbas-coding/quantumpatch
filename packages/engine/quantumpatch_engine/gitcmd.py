"""git commands for a folder someone else may have prepared.

A repository's own .git/config can name programs that git starts by itself (a file-system monitor, hooks, content
filters). A folder from an archive or a shared disk can carry such a config, so reading it must not run them.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

_SAFE = ("git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "safe.bareRepository=explicit",
         "-c", "core.sshCommand=false", "-c", "protocol.allow=never")


def safe_git(root: str | Path) -> list[str]:
    """The start of a git command line for `root`: `[*safe_git(root), "diff", ...]`."""
    base = [*_SAFE, "-C", str(root)]
    proc = subprocess.run([*base, "config", "--local", "--includes", "--null", "--name-only", "--get-regexp",
                           r"^filter\."], capture_output=True, timeout=20)
    off: list[str] = []
    for key in proc.stdout.decode("utf-8", "replace").split("\0"):
        name, _, setting = key.rpartition(".")
        if name and setting.lower() in ("clean", "smudge", "process"):
            off += ["-c", f"{name}.{setting}=", "-c", f"{name}.required=false"]
    return [*_SAFE, *off, "-C", str(root)]


__all__ = ["safe_git"]
