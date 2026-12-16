"""Async SQLAlchemy 2.0 persistence (PostgreSQL + SQLite WAL) & Emit-and-Persist SSE broker."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import secrets
import uuid
from collections.abc import AsyncIterator
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import event, func, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.models import (
    APIKey,
    Base,
    FindingRow,
    Organization,
    Repository,
    ScanRow,
    SuppressionRow,
    TLSEndpointRow,
    TLSProbeRow,
    TraceEventRow,
    VCSInstallation,
    compute_finding_fingerprint,
)
from app.queue import event_broker
from app.schemas import (
    Finding,
    ScanDetail,
    ScanStatus,
    ScanSummary,
    TLSProbeResult,
    TraceEvent,
    TraceEventType,
)

DB_PATH = os.getenv("DB_PATH", "quantumpatch.db")
DEFAULT_ORG_ID = "org_default"

_PLAN_DEFAULT_BUDGETS = {
    "free": 5.0,
    "pro": 50.0,
    "team": 200.0,
    "enterprise": 2500.0,
}

_SCAN_COLUMNS = {
    "org_id",
    "repo_id",
    "repo_url",
    "repo_local_path",
    "commit_sha",
    "base_sha",
    "pr_number",
    "trigger_type",
    "status",
    "compliance_profile",
    "data_shelf_life_years",
    "before_score",
    "after_score",
    "metrics_json",
    "cbom_json",
    "pr_url",
    "error_message",
}
_FINDING_COLUMNS = {
    "fingerprint",
    "file_path",
    "line_start",
    "line_end",
    "language",
    "algorithm",
    "standard_ref",
    "is_false_positive",
    "severity",
    "migration_wave",
    "vulnerability_score",
    "base_urgency_score",
    "urgency_score",
    "exposure_score",
    "risk_score",
    "data_context",
    "ai_reasoning",
    "code_snippet",
    "fix_tier",
    "recommended_target",
    "patch_diff",
    "verification_json",
}
_JSON_COLUMNS = {"metrics_json", "cbom_json", "payload_json", "verification_json", "raw_json"}
_TERMINAL_EVENTS = {TraceEventType.SCAN_COMPLETE.value}

# Cache engines by URL so DB_PATH / DATABASE_URL changes in tests isolate cleanly
_engines: dict[str, tuple[AsyncEngine, async_sessionmaker[AsyncSession]]] = {}


def _db_path() -> str:
    return os.getenv("DB_PATH", DB_PATH)


def _database_url() -> str:
    env_url = os.getenv("DATABASE_URL", "").strip()
    if env_url:
        if env_url.startswith("postgres://"):
            return env_url.replace("postgres://", "postgresql+asyncpg://", 1)
        if env_url.startswith("postgresql://") and "+asyncpg" not in env_url:
            return env_url.replace("postgresql://", "postgresql+asyncpg://", 1)
        return env_url
    return f"sqlite+aiosqlite:///{_db_path()}"


def _get_sessionmaker() -> tuple[AsyncEngine, async_sessionmaker[AsyncSession]]:
    url = _database_url()
    cached = _engines.get(url)
    if cached is not None:
        return cached

    is_sqlite = url.startswith("sqlite")
    kwargs: dict[str, Any] = {"future": True}
    if is_sqlite:
        kwargs["poolclass"] = NullPool
    engine = create_async_engine(url, **kwargs)
    if is_sqlite:
        @event.listens_for(engine.sync_engine, "connect")
        def _set_sqlite_pragmas(dbapi_conn, _connection_record):  # noqa: ANN001
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=30000")
            cursor.close()

    maker = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    _engines[url] = (engine, maker)
    return engine, maker


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id() -> str:
    return uuid.uuid4().hex[:12]


def _dump(value: Any) -> Any:
    if value is None or isinstance(value, str):
        return value
    if hasattr(value, "model_dump"):
        value = value.model_dump(mode="json")
    return json.dumps(value, default=str)


def _load(value: Any, default: Any = None) -> Any:
    if value is None or value == "":
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def _enum_value(value: Any) -> Any:
    return value.value if hasattr(value, "value") else value


def _hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


# ------------------------------------------------------------------------- init / migrations

def _sqlite_additive_migrations(sync_conn) -> None:  # noqa: ANN001
    """Ensure older SQLite DBs gain Phase 0 & Phase 2A columns idempotently."""
    dialect = sync_conn.dialect.name
    if dialect != "sqlite":
        return

    sync_conn.execute(text("PRAGMA journal_mode=WAL"))
    sync_conn.execute(text("PRAGMA synchronous=NORMAL"))

    migrations = {
        "scans": {
            "org_id": "TEXT",
            "repo_id": "TEXT",
            "commit_sha": "TEXT",
            "base_sha": "TEXT",
            "pr_number": "INTEGER",
            "trigger_type": "TEXT DEFAULT 'manual'",
        },
        "findings": {
            "fingerprint": "TEXT",
            "base_urgency_score": "REAL",
        },
        "tls_probes": {
            "org_id": "TEXT",
            "endpoint_id": "TEXT",
        },
    }
    for table, cols_to_add in migrations.items():
        rows = sync_conn.execute(text(f"PRAGMA table_info({table})")).fetchall()
        existing = {r[1] for r in rows}
        for col, col_def in cols_to_add.items():
            if col not in existing:
                sync_conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col} {col_def}"))


async def init_db() -> None:
    """Create tables if missing, apply idempotent column migrations, and seed default org."""
    engine, _ = _get_sessionmaker()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await conn.run_sync(_sqlite_additive_migrations)
    await ensure_default_org()


# ------------------------------------------------------------------ orgs, keys & SaaS CRUD

async def ensure_default_org() -> Organization:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        existing = await session.get(Organization, DEFAULT_ORG_ID)
        if existing is not None:
            return existing
        ts = now_iso()
        org = Organization(
            id=DEFAULT_ORG_ID,
            name="Default Workspace",
            slug="default",
            plan="free",
            monthly_llm_budget_usd=5.0,
            created_at=ts,
            updated_at=ts,
        )
        session.add(org)
        try:
            await session.commit()
            return org
        except Exception:
            await session.rollback()
            existing = await session.get(Organization, DEFAULT_ORG_ID)
            if existing is not None:
                return existing
            raise


async def create_org(name: str, slug: str, plan: str = "free") -> dict[str, Any]:
    await ensure_default_org()
    _, maker = _get_sessionmaker()
    clean_slug = slug.strip().lower().replace(" ", "-")
    org_id = f"org_{new_id()}"
    ts = now_iso()
    budget = _PLAN_DEFAULT_BUDGETS.get(plan, 5.0)
    org = Organization(
        id=org_id,
        name=name.strip(),
        slug=clean_slug,
        plan=plan,
        monthly_llm_budget_usd=budget,
        created_at=ts,
        updated_at=ts,
    )
    async with maker() as session:
        session.add(org)
        await session.commit()
    return {
        "id": org.id,
        "name": org.name,
        "slug": org.slug,
        "plan": org.plan,
        "monthly_llm_budget_usd": org.monthly_llm_budget_usd,
        "created_at": org.created_at,
    }


async def get_org(org_id: str) -> dict[str, Any] | None:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        org = await session.get(Organization, org_id)
        if org is None:
            return None
        return {
            "id": org.id,
            "name": org.name,
            "slug": org.slug,
            "plan": org.plan,
            "monthly_llm_budget_usd": org.monthly_llm_budget_usd,
            "created_at": org.created_at,
            "updated_at": org.updated_at,
        }


async def update_org_billing(
    org_id: str,
    plan: str,
    monthly_llm_budget_usd: float | None = None,
) -> dict[str, Any] | None:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        org = await session.get(Organization, org_id)
        if org is None:
            return None
        org.plan = plan
        org.monthly_llm_budget_usd = (
            monthly_llm_budget_usd
            if monthly_llm_budget_usd is not None
            else _PLAN_DEFAULT_BUDGETS.get(plan, org.monthly_llm_budget_usd)
        )
        org.updated_at = now_iso()
        await session.commit()
        return {
            "id": org.id,
            "name": org.name,
            "slug": org.slug,
            "plan": org.plan,
            "monthly_llm_budget_usd": org.monthly_llm_budget_usd,
            "created_at": org.created_at,
            "updated_at": org.updated_at,
        }


async def create_api_key(
    org_id: str,
    name: str,
    role: str = "developer",
    scopes: list[str] | None = None,
) -> dict[str, Any]:
    raw_token = f"qp_{secrets.token_urlsafe(24)}"
    key_id = f"key_{new_id()}"
    ts = now_iso()
    row = APIKey(
        id=key_id,
        org_id=org_id,
        name=name.strip(),
        key_prefix=raw_token[:12],
        key_hash=_hash_api_key(raw_token),
        role=role,
        scopes_json=json.dumps(scopes or ["*"]),
        created_at=ts,
    )
    _, maker = _get_sessionmaker()
    async with maker() as session:
        session.add(row)
        await session.commit()
    return {
        "id": key_id,
        "org_id": org_id,
        "name": row.name,
        "key_prefix": row.key_prefix,
        "role": row.role,
        "scopes": scopes or ["*"],
        "token": raw_token,
        "created_at": ts,
    }


async def authenticate_api_key(raw_token: str) -> dict[str, Any] | None:
    token_hash = _hash_api_key(raw_token.strip())
    _, maker = _get_sessionmaker()
    async with maker() as session:
        stmt = select(APIKey).where(APIKey.key_hash == token_hash)
        res = await session.execute(stmt)
        key = res.scalar_one_or_none()
        if key is None or key.revoked_at is not None:
            return None
        org = await session.get(Organization, key.org_id)
        key.last_used_at = now_iso()
        await session.commit()
        return {
            "key_id": key.id,
            "org_id": key.org_id,
            "role": key.role,
            "scopes": _load(key.scopes_json, ["*"]),
            "plan": org.plan if org else "free",
        }


async def list_api_keys(org_id: str) -> list[dict[str, Any]]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(APIKey).where(APIKey.org_id == org_id).order_by(APIKey.created_at.desc())
        )
        rows = res.scalars().all()
    return [
        {
            "id": r.id,
            "org_id": r.org_id,
            "name": r.name,
            "key_prefix": r.key_prefix,
            "role": r.role,
            "scopes": _load(r.scopes_json, ["*"]),
            "last_used_at": r.last_used_at,
            "revoked_at": r.revoked_at,
            "created_at": r.created_at,
        }
        for r in rows
    ]


async def revoke_api_key(org_id: str, key_id: str) -> bool:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(APIKey).where(APIKey.org_id == org_id, APIKey.id == key_id)
        )
        key = res.scalar_one_or_none()
        if key is None:
            return False
        key.revoked_at = now_iso()
        await session.commit()
        return True


async def upsert_vcs_installation(
    installation_id: int,
    account_login: str,
    account_type: str = "Organization",
    org_id: str = DEFAULT_ORG_ID,
    provider: str = "github",
) -> dict[str, Any]:
    await ensure_default_org()
    _, maker = _get_sessionmaker()
    ts = now_iso()
    async with maker() as session:
        res = await session.execute(
            select(VCSInstallation).where(VCSInstallation.installation_id == installation_id)
        )
        inst = res.scalar_one_or_none()
        if inst is None:
            inst = VCSInstallation(
                id=f"inst_{new_id()}",
                org_id=org_id,
                provider=provider,
                installation_id=installation_id,
                account_login=account_login,
                account_type=account_type,
                created_at=ts,
                updated_at=ts,
            )
            session.add(inst)
        else:
            inst.account_login = account_login
            inst.account_type = account_type
            inst.updated_at = ts
        await session.commit()
        return {
            "id": inst.id,
            "org_id": inst.org_id,
            "provider": inst.provider,
            "installation_id": inst.installation_id,
            "account_login": inst.account_login,
            "account_type": inst.account_type,
        }


async def list_vcs_installations(org_id: str) -> list[dict[str, Any]]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(VCSInstallation).where(VCSInstallation.org_id == org_id)
        )
        rows = res.scalars().all()
    return [
        {
            "id": r.id,
            "org_id": r.org_id,
            "provider": r.provider,
            "installation_id": r.installation_id,
            "account_login": r.account_login,
            "account_type": r.account_type,
            "created_at": r.created_at,
        }
        for r in rows
    ]


async def get_installation_by_github_id(installation_id: int) -> dict[str, Any] | None:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(VCSInstallation).where(VCSInstallation.installation_id == installation_id)
        )
        inst = res.scalar_one_or_none()
        if inst is None:
            return None
        return {
            "id": inst.id,
            "org_id": inst.org_id,
            "installation_id": inst.installation_id,
            "account_login": inst.account_login,
        }


async def count_org_repositories(org_id: str) -> int:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(func.count(Repository.id)).where(Repository.org_id == org_id)
        )
        return int(res.scalar() or 0)


async def upsert_repository(
    org_id: str,
    full_name: str,
    repo_url: str,
    default_branch: str = "main",
    is_private: bool = False,
    compliance_profile: str = "NIST_PQC",
    data_shelf_life_years: int = 10,
    vcs_installation_id: str | None = None,
) -> dict[str, Any]:
    _, maker = _get_sessionmaker()
    ts = now_iso()
    async with maker() as session:
        res = await session.execute(
            select(Repository).where(Repository.org_id == org_id, Repository.full_name == full_name)
        )
        repo = res.scalar_one_or_none()
        if repo is None:
            repo = Repository(
                id=f"repo_{new_id()}",
                org_id=org_id,
                vcs_installation_id=vcs_installation_id,
                full_name=full_name,
                repo_url=repo_url,
                default_branch=default_branch,
                is_private=is_private,
                compliance_profile=compliance_profile,
                data_shelf_life_years=data_shelf_life_years,
                created_at=ts,
                updated_at=ts,
            )
            session.add(repo)
        else:
            repo.repo_url = repo_url
            repo.default_branch = default_branch
            repo.is_private = is_private
            repo.compliance_profile = compliance_profile
            repo.data_shelf_life_years = data_shelf_life_years
            if vcs_installation_id:
                repo.vcs_installation_id = vcs_installation_id
            repo.updated_at = ts
        await session.commit()
        return {
            "id": repo.id,
            "org_id": repo.org_id,
            "full_name": repo.full_name,
            "repo_url": repo.repo_url,
            "default_branch": repo.default_branch,
            "is_private": repo.is_private,
            "compliance_profile": repo.compliance_profile,
            "data_shelf_life_years": repo.data_shelf_life_years,
            "created_at": repo.created_at,
            "updated_at": repo.updated_at,
        }


async def list_repositories(org_id: str) -> list[dict[str, Any]]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(Repository).where(Repository.org_id == org_id).order_by(Repository.created_at.desc())
        )
        repos = res.scalars().all()
    return [
        {
            "id": r.id,
            "org_id": r.org_id,
            "full_name": r.full_name,
            "repo_url": r.repo_url,
            "default_branch": r.default_branch,
            "is_private": r.is_private,
            "compliance_profile": r.compliance_profile,
            "data_shelf_life_years": r.data_shelf_life_years,
            "created_at": r.created_at,
            "updated_at": r.updated_at,
        }
        for r in repos
    ]


async def delete_repository(org_id: str, repo_id: str) -> bool:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(Repository).where(
                Repository.org_id == org_id,
                Repository.id == repo_id,
            )
        )
        repo = res.scalar_one_or_none()
        if repo is None:
            return False
        await session.delete(repo)
        await session.commit()
        return True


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
        fingerprint=fingerprint or compute_finding_fingerprint(file_path, algorithm),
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
    return p.replace("\\", "/").lstrip("./").strip().lower()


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


def apply_suppressions_to_findings(
    findings: list[Finding],
    suppressions: list[dict[str, Any]],
    only_finding_id: str | None = None,
) -> tuple[list[Finding], int]:
    """Mark findings matching active org suppressions as dismissed and annotate reasoning."""
    if not suppressions:
        return findings, 0

    by_fp: dict[str, dict[str, Any]] = {}
    by_path_alg: dict[tuple[str, str], dict[str, Any]] = {}
    for s in suppressions:
        if s.get("fingerprint"):
            by_fp[str(s["fingerprint"])] = s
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
        fp = compute_finding_fingerprint(f.file_path, f.algorithm, f.line_start)
        sup = by_fp.get(fp) or by_path_alg.get((_norm_repo_path(f.file_path), f.algorithm.strip().upper()))
        if sup is None:
            updated.append(f)
            continue
        matched += 1
        reason_note = str(sup.get("reason") or "Matched workspace suppression rule.").strip()
        prefix = f"[Suppressed · {sup.get('kind', 'risk_accepted')}] {reason_note}"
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


async def upsert_tls_endpoint(org_id: str, domain: str, port: int = 443) -> dict[str, Any]:
    clean_domain = domain.strip().lower()
    _, maker = _get_sessionmaker()
    ts = now_iso()
    async with maker() as session:
        res = await session.execute(
            select(TLSEndpointRow).where(
                TLSEndpointRow.org_id == org_id,
                TLSEndpointRow.domain == clean_domain,
                TLSEndpointRow.port == port,
            )
        )
        ep = res.scalar_one_or_none()
        if ep is None:
            ep = TLSEndpointRow(
                id=f"tls_{new_id()}",
                org_id=org_id,
                domain=clean_domain,
                port=port,
                created_at=ts,
            )
            session.add(ep)
            await session.commit()
        return {
            "id": ep.id,
            "org_id": ep.org_id,
            "domain": ep.domain,
            "port": ep.port,
            "last_status": ep.last_status,
            "last_pqc_hybrid": ep.last_pqc_hybrid,
            "last_checked_at": ep.last_checked_at,
            "created_at": ep.created_at,
        }


async def list_tls_endpoints(org_id: str) -> list[dict[str, Any]]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(TLSEndpointRow)
            .where(TLSEndpointRow.org_id == org_id)
            .order_by(TLSEndpointRow.created_at.desc())
        )
        rows = res.scalars().all()
    return [
        {
            "id": r.id,
            "org_id": r.org_id,
            "domain": r.domain,
            "port": r.port,
            "last_status": r.last_status,
            "last_pqc_hybrid": r.last_pqc_hybrid,
            "last_checked_at": r.last_checked_at,
            "created_at": r.created_at,
        }
        for r in rows
    ]


async def get_tls_endpoint(org_id: str, endpoint_id: str) -> dict[str, Any] | None:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(TLSEndpointRow).where(
                TLSEndpointRow.org_id == org_id,
                TLSEndpointRow.id == endpoint_id,
            )
        )
        r = res.scalar_one_or_none()
        if r is None:
            return None
        return {
            "id": r.id,
            "org_id": r.org_id,
            "domain": r.domain,
            "port": r.port,
            "last_status": r.last_status,
            "last_pqc_hybrid": r.last_pqc_hybrid,
            "last_checked_at": r.last_checked_at,
            "created_at": r.created_at,
        }


async def delete_tls_endpoint(org_id: str, endpoint_id: str) -> bool:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(TLSEndpointRow).where(
                TLSEndpointRow.org_id == org_id,
                TLSEndpointRow.id == endpoint_id,
            )
        )
        row = res.scalar_one_or_none()
        if row is None:
            return False
        await session.delete(row)
        await session.commit()
        return True


async def get_org_monthly_spend_usd(org_id: str) -> float:
    month_prefix = datetime.now(timezone.utc).strftime("%Y-%m")
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(ScanRow.metrics_json).where(
                (ScanRow.org_id == org_id) | (ScanRow.org_id.is_(None) if org_id == DEFAULT_ORG_ID else False),
                ScanRow.created_at.startswith(month_prefix),
            )
        )
        total = 0.0
        for (raw_metrics,) in res.all():
            m = _load(raw_metrics, {})
            total += float(m.get("total_cost_usd") or 0.0)
        return round(total, 6)


async def get_portfolio_summary(org_id: str) -> dict[str, Any]:
    org = await get_org(org_id)
    scans = await list_scans(limit=100, org_id=org_id)
    repos = await list_repositories(org_id)
    spend = await get_org_monthly_spend_usd(org_id)
    suppressions = await list_suppressions(org_id)
    tls_endpoints = await list_tls_endpoints(org_id)

    done_scans = [s for s in scans if s.status == ScanStatus.DONE]
    latest_by_repo: dict[str, ScanSummary] = {}
    for s in done_scans:
        if s.repo_url not in latest_by_repo:
            latest_by_repo[s.repo_url] = s

    scores = [
        float(s.after_score if s.after_score is not None else s.before_score)
        for s in latest_by_repo.values()
        if (s.after_score if s.after_score is not None else s.before_score) is not None
    ]
    avg_readiness = round(sum(scores) / len(scores), 1) if scores else 0.0

    # Aggregate active waves across latest scans per repo
    wave_counts = {"wave_1": 0, "wave_2": 0, "wave_3": 0}
    _, maker = _get_sessionmaker()
    latest_ids = [s.id for s in latest_by_repo.values()]
    if latest_ids:
        async with maker() as session:
            res = await session.execute(
                select(FindingRow.migration_wave).where(
                    FindingRow.scan_id.in_(latest_ids),
                    FindingRow.is_false_positive == 0,
                )
            )
            for (wave,) in res.all():
                key = f"wave_{int(wave)}"
                if key in wave_counts:
                    wave_counts[key] += 1

    leaderboard = [
        {
            "repo_url": s.repo_url,
            "latest_scan_id": s.id,
            "before_score": s.before_score,
            "after_score": s.after_score,
            "effective_score": s.after_score if s.after_score is not None else s.before_score,
            "compliance_profile": s.compliance_profile,
            "pr_url": s.pr_url,
            "updated_at": s.updated_at,
        }
        for s in latest_by_repo.values()
    ]
    leaderboard.sort(key=lambda item: float(item["effective_score"] or 0.0), reverse=True)

    trend = [
        {
            "scan_id": s.id,
            "repo_url": s.repo_url,
            "score": s.after_score if s.after_score is not None else s.before_score,
            "created_at": s.created_at,
        }
        for s in reversed(done_scans[:20])
        if (s.after_score if s.after_score is not None else s.before_score) is not None
    ]

    return {
        "organization": org,
        "aggregate_readiness_score": avg_readiness,
        "total_repos": len(repos),
        "scanned_repos": len(latest_by_repo),
        "total_scans": len(scans),
        "active_waves": wave_counts,
        "active_suppressions": len(suppressions),
        "monitored_tls_endpoints": len(tls_endpoints),
        "monthly_llm_spend_usd": spend,
        "monthly_llm_budget_usd": org["monthly_llm_budget_usd"] if org else 1.0,
        "leaderboard": leaderboard,
        "trend": trend,
    }


# --------------------------------------------------------------------------- scans

async def create_scan(
    repo_url: str,
    compliance_profile: str = "NIST_PQC",
    data_shelf_life_years: int = 10,
    scan_id: str | None = None,
    org_id: str | None = DEFAULT_ORG_ID,
    repo_id: str | None = None,
    commit_sha: str | None = None,
    base_sha: str | None = None,
    pr_number: int | None = None,
    trigger_type: str = "manual",
) -> str:
    scan_id = scan_id or new_id()
    ts = now_iso()
    row = ScanRow(
        id=scan_id,
        org_id=org_id or DEFAULT_ORG_ID,
        repo_id=repo_id,
        repo_url=repo_url,
        commit_sha=commit_sha,
        base_sha=base_sha,
        pr_number=pr_number,
        trigger_type=trigger_type,
        status=ScanStatus.QUEUED.value,
        compliance_profile=str(_enum_value(compliance_profile)),
        data_shelf_life_years=data_shelf_life_years,
        metrics_json="{}",
        created_at=ts,
        updated_at=ts,
    )
    _, maker = _get_sessionmaker()
    async with maker() as session:
        session.add(row)
        await session.commit()
    return scan_id


async def update_scan(scan_id: str, **fields: Any) -> None:
    """Update any scans column, e.g. update_scan(id, status="done", after_score=78.0)."""
    unknown = set(fields) - _SCAN_COLUMNS
    if unknown:
        raise ValueError(f"Unknown scans columns: {sorted(unknown)}")
    if not fields:
        return
    _, maker = _get_sessionmaker()
    async with maker() as session:
        row = await session.get(ScanRow, scan_id)
        if row is None:
            return
        for key, val in fields.items():
            val = _enum_value(val)
            setattr(row, key, _dump(val) if key in _JSON_COLUMNS else val)
        row.updated_at = now_iso()
        await session.commit()


def _row_to_summary_dict(row: ScanRow) -> dict[str, Any]:
    return {
        "id": row.id,
        "repo_url": row.repo_url,
        "repo_local_path": row.repo_local_path,
        "status": row.status,
        "compliance_profile": row.compliance_profile,
        "data_shelf_life_years": row.data_shelf_life_years,
        "before_score": row.before_score,
        "after_score": row.after_score,
        "metrics_json": _load(row.metrics_json, {}),
        "cbom_json": _load(row.cbom_json, None),
        "pr_url": row.pr_url,
        "error_message": row.error_message,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


def _org_matches(col, org_id: str | None):  # noqa: ANN001
    if org_id is None:
        return True
    if org_id == DEFAULT_ORG_ID:
        return (col == DEFAULT_ORG_ID) | col.is_(None)
    return col == org_id


async def get_scan_tenant_meta(scan_id: str) -> dict[str, Any] | None:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        row = await session.get(ScanRow, scan_id)
    if row is None:
        return None
    return {
        "org_id": row.org_id or DEFAULT_ORG_ID,
        "repo_id": row.repo_id,
        "repo_url": row.repo_url,
    }


async def get_scan(
    scan_id: str,
    include_findings: bool = True,
    org_id: str | None = None,
) -> ScanDetail | None:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        row = await session.get(ScanRow, scan_id)
    if row is None:
        return None
    if org_id is not None:
        row_org = row.org_id or DEFAULT_ORG_ID
        if row_org != org_id:
            return None
    d = _row_to_summary_dict(row)
    d["findings"] = await list_findings(scan_id) if include_findings else []
    return ScanDetail(**d)


async def list_scans(limit: int = 50, org_id: str | None = None) -> list[ScanSummary]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        stmt = select(ScanRow)
        if org_id is not None:
            stmt = stmt.where(_org_matches(ScanRow.org_id, org_id))
        stmt = stmt.order_by(ScanRow.created_at.desc()).limit(limit)
        res = await session.execute(stmt)
        rows = res.scalars().all()
    out: list[ScanSummary] = []
    for row in rows:
        d = _row_to_summary_dict(row)
        d.pop("cbom_json", None)
        d.pop("repo_local_path", None)
        out.append(ScanSummary(**d))
    return out


# ------------------------------------------------------------------------ findings

def _finding_to_row(f: Finding, scan_id: str) -> FindingRow:
    data = f.model_copy(update={"scan_id": scan_id}).model_dump(mode="json")
    return FindingRow(
        id=data["id"],
        scan_id=scan_id,
        fingerprint=compute_finding_fingerprint(data["file_path"], data["algorithm"], data["line_start"]),
        file_path=data["file_path"],
        line_start=int(data["line_start"]),
        line_end=int(data["line_end"]),
        language=data["language"],
        algorithm=data["algorithm"],
        standard_ref=data.get("standard_ref", ""),
        is_false_positive=int(bool(data.get("is_false_positive", False))),
        severity=data["severity"],
        migration_wave=int(data["migration_wave"]),
        vulnerability_score=float(data.get("vulnerability_score", 0.0)),
        base_urgency_score=data.get("base_urgency_score"),
        urgency_score=float(data.get("urgency_score", 0.0)),
        exposure_score=float(data.get("exposure_score", 0.0)),
        risk_score=float(data.get("risk_score", 0.0)),
        data_context=data.get("data_context", ""),
        ai_reasoning=data.get("ai_reasoning", ""),
        code_snippet=data.get("code_snippet", ""),
        fix_tier=data["fix_tier"],
        recommended_target=data.get("recommended_target", ""),
        patch_diff=data.get("patch_diff", ""),
        verification_json=_dump(data.get("verification_json", {})) or "{}",
    )


async def save_findings(scan_id: str, findings: list[Finding]) -> None:
    """Upsert findings (by id), keeping scan_id, fingerprint, and base_urgency_score current."""
    if not findings:
        return
    _, maker = _get_sessionmaker()
    async with maker() as session:
        for f in findings:
            await session.merge(_finding_to_row(f, scan_id))
        await session.commit()


async def update_finding(finding_id: str, **fields: Any) -> None:
    unknown = set(fields) - _FINDING_COLUMNS
    if unknown:
        raise ValueError(f"Unknown findings columns: {sorted(unknown)}")
    if not fields:
        return
    _, maker = _get_sessionmaker()
    async with maker() as session:
        row = await session.get(FindingRow, finding_id)
        if row is None:
            return
        for key, val in fields.items():
            val = _enum_value(val)
            if key in _JSON_COLUMNS:
                val = _dump(val)
            elif key == "is_false_positive":
                val = int(bool(val))
            setattr(row, key, val)
        await session.commit()


async def list_findings(scan_id: str) -> list[Finding]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(FindingRow)
            .where(FindingRow.scan_id == scan_id)
            .order_by(FindingRow.risk_score.desc(), FindingRow.file_path, FindingRow.line_start)
        )
        rows = res.scalars().all()
    out: list[Finding] = []
    for row in rows:
        out.append(
            Finding(
                id=row.id,
                scan_id=row.scan_id,
                file_path=row.file_path,
                line_start=row.line_start,
                line_end=row.line_end,
                language=row.language,
                algorithm=row.algorithm,
                standard_ref=row.standard_ref,
                is_false_positive=bool(row.is_false_positive),
                severity=row.severity,
                migration_wave=row.migration_wave,  # type: ignore[arg-type]
                vulnerability_score=row.vulnerability_score,
                base_urgency_score=row.base_urgency_score,
                urgency_score=row.urgency_score,
                exposure_score=row.exposure_score,
                risk_score=row.risk_score,
                data_context=row.data_context,
                ai_reasoning=row.ai_reasoning,
                code_snippet=row.code_snippet,
                fix_tier=row.fix_tier,
                recommended_target=row.recommended_target,
                patch_diff=row.patch_diff,
                verification_json=_load(row.verification_json, {}),
            )
        )
    return out


async def get_finding(finding_id: str) -> Finding | None:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        row = await session.get(FindingRow, finding_id)
        if row is None:
            return None
        return next((f for f in await list_findings(row.scan_id) if f.id == finding_id), None)


# -------------------------------------------------------------- trace events / SSE

def _row_to_event(row: TraceEventRow) -> TraceEvent:
    return TraceEvent(
        id=row.id,
        scan_id=row.scan_id,
        event_type=TraceEventType(row.event_type),
        stage=row.stage,
        tool_name=row.tool_name,
        message=row.message,
        payload_json=_load(row.payload_json, {}),
        created_at=row.created_at,
    )


async def emit_event(
    scan_id: str,
    event_type: TraceEventType | str,
    stage: str,
    message: str,
    tool_name: str | None = None,
    payload: dict[str, Any] | None = None,
) -> TraceEvent:
    """Persist a trace event, then publish to local queues & optional Redis Pub/Sub."""
    etype = TraceEventType(_enum_value(event_type))
    payload = payload or {}
    ts = now_iso()
    row = TraceEventRow(
        scan_id=scan_id,
        event_type=etype.value,
        stage=stage,
        tool_name=tool_name,
        message=message,
        payload_json=_dump(payload) or "{}",
        created_at=ts,
    )
    _, maker = _get_sessionmaker()
    async with maker() as session:
        session.add(row)
        await session.commit()
        await session.refresh(row)

    event_obj = TraceEvent(
        id=row.id,
        scan_id=scan_id,
        event_type=etype,
        stage=stage,
        tool_name=tool_name,
        message=message,
        payload_json=payload,
        created_at=ts,
    )
    await event_broker.publish(scan_id, event_obj)
    return event_obj


async def list_trace_events(scan_id: str, after_id: int = 0) -> list[TraceEvent]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(TraceEventRow)
            .where(TraceEventRow.scan_id == scan_id, TraceEventRow.id > after_id)
            .order_by(TraceEventRow.id)
        )
        rows = res.scalars().all()
    return [_row_to_event(r) for r in rows]


def subscribe(scan_id: str) -> asyncio.Queue[TraceEvent]:
    return event_broker.subscribe(scan_id)


def unsubscribe(scan_id: str, queue: asyncio.Queue[TraceEvent]) -> None:
    event_broker.unsubscribe(scan_id, queue)


async def stream_events(
    scan_id: str,
    after_id: int = 0,
    heartbeat_s: float = 15.0,
    stop_on_complete: bool = True,
) -> AsyncIterator[TraceEvent | None]:
    queue = subscribe(scan_id)
    try:
        last_id = after_id
        saw_complete = False
        for ev in await list_trace_events(scan_id, after_id):
            last_id = ev.id or last_id
            saw_complete = saw_complete or ev.event_type.value in _TERMINAL_EVENTS
            yield ev
        if stop_on_complete and saw_complete:
            scan = await get_scan(scan_id, include_findings=False)
            if scan is None or scan.status in (ScanStatus.DONE, ScanStatus.ERROR):
                return
        while True:
            try:
                ev = await asyncio.wait_for(queue.get(), timeout=heartbeat_s)
            except asyncio.TimeoutError:
                yield None
                continue
            if ev.id is not None and ev.id <= last_id:
                continue
            last_id = ev.id or last_id
            yield ev
            if stop_on_complete and ev.event_type.value in _TERMINAL_EVENTS:
                return
    finally:
        unsubscribe(scan_id, queue)


async def sse_stream(scan_id: str, after_id: int = 0) -> AsyncIterator[str]:
    async for ev in stream_events(scan_id, after_id=after_id):
        if ev is None:
            yield ": keep-alive\n\n"
            continue
        yield f"id: {ev.id}\ndata: {ev.model_dump_json()}\n\n"


# ---------------------------------------------------------------------- tls probes

async def save_tls_probe(
    result: TLSProbeResult,
    org_id: str | None = DEFAULT_ORG_ID,
    endpoint_id: str | None = None,
) -> TLSProbeResult:
    probe = result.model_copy(update={"id": result.id or new_id(), "created_at": now_iso()})
    row = TLSProbeRow(
        id=probe.id,
        org_id=org_id or DEFAULT_ORG_ID,
        endpoint_id=endpoint_id,
        domain=probe.domain,
        port=probe.port,
        tls_version=probe.tls_version,
        cipher=probe.cipher,
        cert_algo=probe.cert_algo,
        pqc_hybrid_supported=int(bool(probe.pqc_hybrid_supported)),
        negotiated_group=probe.negotiated_group,
        raw_json=_dump(probe.raw_json) or "{}",
        created_at=str(probe.created_at),
    )
    resolved_org = org_id or DEFAULT_ORG_ID
    clean_domain = probe.domain.strip().lower()
    _, maker = _get_sessionmaker()
    async with maker() as session:
        ep = await session.get(TLSEndpointRow, endpoint_id) if endpoint_id else None
        if ep is None:
            res = await session.execute(
                select(TLSEndpointRow).where(
                    TLSEndpointRow.org_id == resolved_org,
                    TLSEndpointRow.domain == clean_domain,
                    TLSEndpointRow.port == probe.port,
                )
            )
            ep = res.scalar_one_or_none()
        if ep is not None:
            row.endpoint_id = ep.id
            ep.last_pqc_hybrid = bool(probe.pqc_hybrid_supported)
            ep.last_status = str((probe.raw_json or {}).get("verdict_level") or probe.tls_version or "probed")
            ep.last_checked_at = str(probe.created_at)
        await session.merge(row)
        await session.commit()
    return probe


async def list_tls_probes(limit: int = 20, org_id: str | None = None) -> list[TLSProbeResult]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        stmt = select(TLSProbeRow)
        if org_id is not None:
            stmt = stmt.where(_org_matches(TLSProbeRow.org_id, org_id))
        res = await session.execute(stmt.order_by(TLSProbeRow.created_at.desc()).limit(limit))
        rows = res.scalars().all()
    out: list[TLSProbeResult] = []
    for row in rows:
        out.append(
            TLSProbeResult(
                id=row.id,
                domain=row.domain,
                port=row.port,
                tls_version=row.tls_version,
                cipher=row.cipher,
                cert_algo=row.cert_algo,
                pqc_hybrid_supported=bool(row.pqc_hybrid_supported),
                negotiated_group=row.negotiated_group,
                raw_json=_load(row.raw_json, {}),
                created_at=row.created_at,
            )
        )
    return out
