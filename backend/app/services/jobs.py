"""Background job dispatch for scan and fix pipelines.

Jobs go to the Redis queue when it is configured (processed by `app.worker`);
otherwise they run as in-process asyncio tasks.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from app import db
from app.graphs import run_fix_pipeline, run_scan_pipeline
from app.queue import JobQueue
from app.schemas import ScanStatus

logger = logging.getLogger("quantumpatch")

# Keep strong references to background tasks so Python GC never cancels them
_background_tasks: set[asyncio.Task] = set()

# Scan ids with a fix pipeline currently running in this process (double-run guard)
_fixing_scans: set[str] = set()


def track_task(coro) -> asyncio.Task:  # noqa: ANN001
    task = asyncio.create_task(coro)
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)
    return task


def cancel_background_tasks() -> None:
    for task in list(_background_tasks):
        task.cancel()


def is_fix_running(scan_id: str) -> bool:
    return scan_id in _fixing_scans


async def dispatch_scan(
    scan_id: str,
    repo_url: str,
    compliance_profile: Any,
    data_shelf_life_years: Any,
) -> None:
    """Run Graph 1 (Scan & Plan) via the job queue, or in-process when no queue is configured."""
    job_queue = JobQueue()
    enqueued = False
    if job_queue.is_redis_enabled:
        enqueued = await job_queue.enqueue(
            "scan",
            {
                "scan_id": scan_id,
                "repo_url": repo_url,
                "compliance_profile": compliance_profile,
                "data_shelf_life_years": data_shelf_life_years,
            },
        )
    if not enqueued:
        track_task(
            run_scan_pipeline(
                scan_id=scan_id,
                repo_url=repo_url,
                compliance_profile=compliance_profile,
                data_shelf_life_years=data_shelf_life_years,
            )
        )


async def _run_fix_background(scan_id: str, prev_status: ScanStatus | str) -> None:
    """Execute Graph 2 asynchronously while tracking double-run locks and clean error recovery."""
    try:
        await run_fix_pipeline(scan_id)
    except ValueError as exc:
        logger.warning("Fix precondition failed for scan %s: %s", scan_id, exc)
        await db.update_scan(scan_id, status=prev_status)
    except Exception as exc:
        logger.exception("Fix pipeline failed for scan %s", scan_id, exc_info=exc)
        await db.update_scan(scan_id, status=ScanStatus.ERROR, error_message="Auto-fix pipeline failed")
    finally:
        _fixing_scans.discard(scan_id)


async def dispatch_fix(scan_id: str, prev_status: ScanStatus | str) -> None:
    """Run Graph 2 (Remediate & Self-Verify) via the job queue, or in-process when no queue is configured."""
    job_queue = JobQueue()
    enqueued = False
    if job_queue.is_redis_enabled:
        enqueued = await job_queue.enqueue(
            "fix",
            {
                "scan_id": scan_id,
                "prev_status": getattr(prev_status, "value", str(prev_status)),
            },
        )
    if not enqueued:
        _fixing_scans.add(scan_id)
        track_task(_run_fix_background(scan_id, prev_status))
