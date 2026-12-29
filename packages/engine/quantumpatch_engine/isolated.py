"""Run the scan of an untrusted repository in a process of its own, with a time and a memory limit.

A regular expression or parser that gets stuck on a crafted file can't be interrupted from inside Python and holds
the whole interpreter. For a server that scans other people's code, that must not stop everyone else. The child also
starts without the parent's environment, so the server's secrets aren't in the process that reads hostile files.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
from typing import Any

_KEEP_ENV = ("PATH", "PYTHONPATH", "LD_LIBRARY_PATH", "LANG", "LC_ALL", "SYSTEMROOT", "VIRTUAL_ENV", "GIT_EXEC_PATH")
_MAX_OUTPUT = 200 * 1024 * 1024


class IsolatedScanError(RuntimeError):
    """The scan didn't finish: too slow, too much memory, or it crashed. The message is safe to show."""


def _scan(root: str, max_candidates: int | None) -> Any:
    from quantumpatch_engine.scanner.engine import scan_repo

    return scan_repo(root, max_candidates)


def _dependencies(scan_id: str, root: str) -> Any:
    from quantumpatch_engine.scanner.dep_audit import audit_repo_dependencies

    return audit_repo_dependencies(scan_id, root)


_TASKS = {"scan": _scan, "dependencies": _dependencies}


def run_isolated_sync(task: str, *args: Any, timeout_s: float = 600, memory_mb: int = 2048) -> Any:
    env = {k: os.environ[k] for k in _KEEP_ENV if k in os.environ}
    # sys.path goes along so that the child finds the same installation; -P keeps its own folder out of it.
    request = json.dumps({"task": task, "args": args, "memory_mb": memory_mb,
                          "path": [p for p in sys.path if p and os.path.isabs(p)]})
    boot = ("import json,sys; r=json.load(sys.stdin); sys.path[:]=r['path']; "
            "from quantumpatch_engine.isolated import _child; _child(r)")
    with tempfile.TemporaryDirectory(prefix="qp_scan_") as cwd, tempfile.TemporaryFile() as out:
        try:
            proc = subprocess.run([sys.executable, "-P", "-c", boot], input=request.encode(), stdout=out,
                                  stderr=subprocess.PIPE, cwd=cwd, env=env, timeout=timeout_s, start_new_session=True)
        except subprocess.TimeoutExpired:
            raise IsolatedScanError(f"The scan took longer than {timeout_s:.0f} seconds and was stopped.") from None
        if proc.returncode != 0:
            tail = proc.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or [f"exit status {proc.returncode}"]
            why = "it ran out of memory" if proc.returncode < 0 or "MemoryError" in tail[0] else tail[0][:300]
            raise IsolatedScanError(f"The scan stopped: {why}.")
        if out.tell() > _MAX_OUTPUT:
            raise IsolatedScanError("The scan found too much to process.")
        out.seek(0)
        return json.load(out)


async def run_isolated(task: str, *args: Any, timeout_s: float = 600, memory_mb: int = 2048) -> Any:
    return await asyncio.to_thread(run_isolated_sync, task, *args, timeout_s=timeout_s, memory_mb=memory_mb)


def _child(request: dict[str, Any]) -> None:
    try:
        import resource

        limit = int(request["memory_mb"]) * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    except (ImportError, ValueError, OSError):   # not on Windows; a lower hard limit is fine
        pass
    result = _TASKS[request["task"]](*request["args"])
    json.dump(result, sys.stdout, default=lambda o: o.model_dump(mode="json") if hasattr(o, "model_dump") else str(o))


__all__ = ["IsolatedScanError", "run_isolated", "run_isolated_sync"]
