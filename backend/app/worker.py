"""Standalone async Redis worker for executing QuantumPatch scan & remediation jobs.

Run:
    cd backend
    .\\.venv\\Scripts\\python.exe -m app.worker
"""

from __future__ import annotations

import asyncio
import logging
import os

from app import db
from app.graphs.fix_graph import run_fix_pipeline
from app.graphs.scan_graph import run_scan_pipeline
from app.queue import job_queue
from app.schemas import ScanStatus
from quantumpatch_engine.scanner import remove_clone

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("quantumpatch.worker")


def _ephemeral_clones_enabled() -> bool:
    return os.getenv("EPHEMERAL_CLONES", "false").lower() in ("1", "true", "yes")


async def process_job(job: dict) -> None:
    job_type = str(job.get("type", ""))
    payload = dict(job.get("payload") or {})
    if job_type == "scan":
        scan_id = str(payload["scan_id"])
        await run_scan_pipeline(
            scan_id=scan_id,
            repo_url=str(payload["repo_url"]),
            compliance_profile=str(payload.get("compliance_profile") or "NIST_PQC"),
            data_shelf_life_years=int(payload.get("data_shelf_life_years") or 10),
        )
        if _ephemeral_clones_enabled():
            scan = await db.get_scan(scan_id, include_findings=False)
            if scan and scan.repo_local_path:
                await asyncio.to_thread(remove_clone, scan.repo_local_path)
                await db.update_scan(scan_id, repo_local_path=None)
    elif job_type == "fix":
        scan_id = str(payload["scan_id"])
        prev_status = str(payload.get("prev_status") or ScanStatus.DONE.value)
        try:
            await run_fix_pipeline(scan_id)
        except ValueError as exc:
            logger.warning("Worker fix precondition failed for scan %s: %s", scan_id, exc)
            await db.update_scan(scan_id, status=prev_status)
        except Exception as exc:
            logger.exception("Worker fix pipeline failed for scan %s", scan_id, exc_info=exc)
            await db.update_scan(scan_id, status=ScanStatus.ERROR, error_message="Auto-fix pipeline failed")
    else:
        logger.warning("Unknown job type: %s", job_type)


async def worker_loop() -> None:
    await db.init_db()
    logger.info("QuantumPatch worker started (redis=%s)", job_queue.is_redis_enabled)
    while True:
        job = await job_queue.dequeue(timeout_s=5)
        if job is None:
            continue
        try:
            await process_job(job)
        except Exception as exc:  # noqa: BLE001
            logger.exception("Worker job failed: %s", job, exc_info=exc)


if __name__ == "__main__":
    asyncio.run(worker_loop())
