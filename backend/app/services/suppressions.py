"""Keep stored scans in step with the suppressions: dismissing, and taking a dismissal back."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from quantumpatch_engine.cbom import generate_cbom
from quantumpatch_engine.scoring import compute_readiness_score

from app import db
from app.schemas import Finding, ScanDetail, ScanStatus

logger = logging.getLogger("quantumpatch")


async def save_rescored(scan: ScanDetail, findings: list[Finding]) -> dict[str, Any]:
    """Store changed findings with the scores and CBOM that follow from them."""
    before = compute_readiness_score(findings, exclude_verified_fixes=False)
    after = compute_readiness_score(findings, exclude_verified_fixes=True) if scan.after_score is not None else None
    cbom = generate_cbom(scan_id=scan.id, repo_url=scan.repo_url, findings=findings,
                         compliance_profile=scan.compliance_profile, data_shelf_life_years=scan.data_shelf_life_years,
                         before_score=before, after_score=after)
    await db.save_findings(scan.id, findings)
    await db.update_scan(scan.id, before_score=before, after_score=after, cbom_json=cbom)
    return {"scan_id": scan.id, "before_score": before, "after_score": after}


async def lift_suppression(org_id: str, sup: dict[str, Any]) -> int:
    """After `sup` was deleted or expired: its findings count again, unless another suppression covers them.
    Returns how many scans changed. A scan that is being fixed is left alone."""
    changed = 0
    for scan_id in await db.scans_dismissed_by(org_id, sup):
        scan = await db.get_scan(scan_id, include_findings=True, org_id=org_id)
        if scan is None or scan.status not in (ScanStatus.DONE, ScanStatus.ERROR):
            continue
        findings, lifted = db.lift_suppression_from_findings(scan.findings, sup)
        if not lifted:
            continue
        repo_id = (await db.get_scan_tenant_meta(scan_id) or {}).get("repo_id")
        findings, _ = db.apply_suppressions_to_findings(findings, await db.list_active_suppressions(org_id, repo_id))
        await save_rescored(scan, findings)
        changed += 1
    return changed


async def lift_expired_forever(every_s: float = 3600) -> None:
    """Expired suppressions stop counting within the hour, not only at the next scan."""
    while True:
        await asyncio.sleep(every_s)
        try:
            async with db.named_lock("lift-expired-suppressions"):
                for sup in await db.expired_suppressions():
                    await lift_suppression(sup["org_id"], sup)
        except Exception as exc:  # noqa: BLE001 - e.g. the database is briefly unreachable: next hour again
            logger.exception("Could not lift expired suppressions", exc_info=exc)
