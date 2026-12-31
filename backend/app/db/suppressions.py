"""False-positive / risk-acceptance suppressions and applying them to findings."""

from __future__ import annotations

from typing import Any

from sqlalchemy import or_, select

from app.db._util import new_id, now_iso
from app.db.session import _get_sessionmaker
from app.models import (
    FindingRow,
    ScanRow,
    SuppressionRow,
    compute_finding_fingerprint,
)
from app.schemas import Finding


async def create_suppression(
    org_id: str,
    file_path: str,
    algorithm: str,
    kind: str = "false_positive",
    reason: str = "",
    repo_id: str | None = None,
    fingerprint: str | None = None,
    created_by: str | None = None,
    expires_at: str | None = None,
) -> dict[str, Any]:
    row = SuppressionRow(
        id=f"sup_{new_id()}",
        org_id=org_id,
        repo_id=repo_id,
        fingerprint=fingerprint,  # None: matches every hit of `algorithm` in `file_path`
        file_path=file_path,
        algorithm=algorithm,
        kind=kind,
        reason=reason,
        created_by=created_by,
        expires_at=expires_at,
        created_at=now_iso(),
    )
    _, maker = _get_sessionmaker()
    async with maker() as session:
        session.add(row)
        await session.commit()
    return {
        "id": row.id,
        "org_id": row.org_id,
        "repo_id": row.repo_id,
        "fingerprint": row.fingerprint,
        "file_path": row.file_path,
        "algorithm": row.algorithm,
        "kind": row.kind,
        "reason": row.reason,
        "created_by": row.created_by,
        "expires_at": row.expires_at,
        "created_at": row.created_at,
    }


async def list_suppressions(org_id: str, repo_id: str | None = None) -> list[dict[str, Any]]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        stmt = select(SuppressionRow).where(SuppressionRow.org_id == org_id)
        if repo_id:
            stmt = stmt.where(SuppressionRow.repo_id == repo_id)
        res = await session.execute(stmt.order_by(SuppressionRow.created_at.desc()))
        rows = res.scalars().all()
    return [
        {
            "id": r.id,
            "org_id": r.org_id,
            "repo_id": r.repo_id,
            "fingerprint": r.fingerprint,
            "file_path": r.file_path,
            "algorithm": r.algorithm,
            "kind": r.kind,
            "reason": r.reason,
            "created_by": r.created_by,
            "expires_at": r.expires_at,
            "created_at": r.created_at,
        }
        for r in rows
    ]


def _norm_repo_path(p: str) -> str:
    p = p.replace("\\", "/").strip()
    while p.startswith("./"):
        p = p[2:]
    return p.lstrip("/").lower()


async def list_active_suppressions(org_id: str, repo_id: str | None = None) -> list[dict[str, Any]]:
    """Return non-expired org-wide (and optional repo-scoped) suppressions."""
    now_str = now_iso()
    all_rows = await list_suppressions(org_id)
    active: list[dict[str, Any]] = []
    for s in all_rows:
        if s.get("repo_id") and repo_id and s["repo_id"] != repo_id:
            continue
        if s.get("repo_id") and not repo_id:
            continue
        exp = s.get("expires_at")
        if exp and str(exp) < now_str:
            continue
        active.append(s)
    return active


def _note(sup: dict[str, Any]) -> str:
    """What a suppression writes in front of the reasoning of each finding it dismisses."""
    reason = str(sup.get("reason") or "Matched workspace suppression rule.").strip()
    return f"[Suppressed · {sup.get('kind', 'risk_accepted')}] {reason}"


async def scans_dismissed_by(org_id: str, sup: dict[str, Any]) -> list[str]:
    """Scans that hold findings which this suppression dismissed."""
    _, maker = _get_sessionmaker()
    async with maker() as session:
        stmt = select(ScanRow.id).where(
            ScanRow.org_id == org_id, ScanRow.id.in_(select(FindingRow.scan_id).where(
                FindingRow.is_false_positive == 1, FindingRow.algorithm.ilike(sup["algorithm"], escape="\\"),
                FindingRow.ai_reasoning.startswith(_note(sup), autoescape=True))))
        if sup.get("repo_id"):
            stmt = stmt.where(or_(ScanRow.repo_id == sup["repo_id"], ScanRow.repo_id.is_(None)))
        return list(await session.scalars(stmt))


async def expired_suppressions() -> list[dict[str, Any]]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        orgs = await session.scalars(select(SuppressionRow.org_id).where(
            SuppressionRow.expires_at.is_not(None), SuppressionRow.expires_at < now_iso()).distinct())
        orgs = list(orgs)
    now = now_iso()
    return [s for org_id in orgs for s in await list_suppressions(org_id) if s["expires_at"] and s["expires_at"] < now]


def lift_suppression_from_findings(findings: list[Finding], sup: dict[str, Any]) -> tuple[list[Finding], int]:
    """Undo apply_suppressions_to_findings() for one suppression."""
    note, out, lifted = _note(sup), [], 0
    for f in findings:
        rest = f.ai_reasoning.removeprefix(note)
        if f.is_false_positive and rest != f.ai_reasoning and (not rest or rest.startswith(" — ")):
            plain = f.model_copy(update={"is_false_positive": False, "ai_reasoning": rest.removeprefix(" — ")})
            if apply_suppressions_to_findings([plain], [sup])[1]:   # really this one, not another with the same reason
                f, lifted = plain, lifted + 1
        out.append(f)
    return out, lifted


def apply_suppressions_to_findings(
    findings: list[Finding],
    suppressions: list[dict[str, Any]],
    only_finding_id: str | None = None,
) -> tuple[list[Finding], int]:
    """Mark findings matching active org suppressions as dismissed and annotate reasoning."""
    if not suppressions:
        return findings, 0

    # A suppression with a fingerprint covers exactly one finding; one without covers every hit of
    # its algorithm in its file (suppressions created through the API without a finding).
    by_fp: dict[str, dict[str, Any]] = {}
    by_path_alg: dict[tuple[str, str], dict[str, Any]] = {}
    for s in suppressions:
        if s.get("fingerprint"):
            by_fp[str(s["fingerprint"])] = s
        else:
            by_path_alg[(_norm_repo_path(str(s["file_path"])), str(s["algorithm"]).strip().upper())] = s

    updated: list[Finding] = []
    matched = 0
    for f in findings:
        if f.is_false_positive:
            updated.append(f)
            continue
        if only_finding_id and f.id != only_finding_id:
            updated.append(f)
            continue
        legacy_fp = compute_finding_fingerprint(f.file_path, f.algorithm, f.line_start)  # older suppressions
        sup = (
            (by_fp.get(f.fingerprint) if f.fingerprint else None)
            or by_fp.get(legacy_fp)
            or by_path_alg.get((_norm_repo_path(f.file_path), f.algorithm.strip().upper()))
        )
        if sup is None:
            updated.append(f)
            continue
        matched += 1
        prefix = _note(sup)
        new_reasoning = (
            f.ai_reasoning
            if f.ai_reasoning.startswith("[Suppressed")
            else (f"{prefix} — {f.ai_reasoning}" if f.ai_reasoning else prefix)
        )
        updated.append(f.model_copy(update={"is_false_positive": True, "ai_reasoning": new_reasoning}))
    return updated, matched


async def delete_suppression(org_id: str, suppression_id: str) -> bool:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(SuppressionRow).where(
                SuppressionRow.org_id == org_id,
                SuppressionRow.id == suppression_id,
            )
        )
        row = res.scalar_one_or_none()
        if row is None:
            return False
        await session.delete(row)
        await session.commit()
        return True
