"""Onboarded repositories and the organization readiness portfolio."""

from __future__ import annotations

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, Field

from app import db
from app.api.errors import api_error
from app.auth import AuthContext, get_auth_context, require_role
from app.quotas import check_repo_quota, get_plan_limits
from quantumpatch_engine.scanner import validate_github_repo_url

router = APIRouter()


class OnboardRepoRequest(BaseModel):
    repo_url: str = Field(..., min_length=5, max_length=500)
    full_name: str | None = Field(default=None, max_length=200)
    default_branch: str = Field(default="main", max_length=100)
    is_private: bool = False
    compliance_profile: str = Field(default="NIST_PQC")
    data_shelf_life_years: int = Field(default=10, ge=1, le=50)


@router.get("/api/repos")
async def get_org_repos(ctx: AuthContext = Depends(get_auth_context)) -> list[dict[str, object]]:
    """List onboarded repositories for the active organization."""
    return await db.list_repositories(ctx.org_id)


@router.post("/api/repos", status_code=status.HTTP_201_CREATED)
async def onboard_org_repo(
    body: OnboardRepoRequest,
    ctx: AuthContext = Depends(require_role("owner", "admin", "developer")),
) -> dict[str, object]:
    """Onboard a GitHub repository into the active workspace after validating plan quotas."""
    try:
        repo_url = validate_github_repo_url(body.repo_url)
    except ValueError as exc:
        raise api_error(status.HTTP_400_BAD_REQUEST, str(exc), "INVALID_REPO_URL") from exc

    derived_name = repo_url.replace("https://github.com/", "").rstrip("/")
    full_name = (body.full_name or derived_name).strip()
    await check_repo_quota(ctx.org_id, is_private=body.is_private, full_name=full_name)
    return await db.upsert_repository(
        org_id=ctx.org_id,
        full_name=full_name,
        repo_url=repo_url,
        default_branch=body.default_branch.strip() or "main",
        is_private=body.is_private,
        compliance_profile=body.compliance_profile,
        data_shelf_life_years=body.data_shelf_life_years,
    )


@router.delete("/api/repos/{repo_id}")
async def remove_org_repo(
    repo_id: str,
    ctx: AuthContext = Depends(require_role("owner", "admin")),
) -> dict[str, object]:
    """Remove an onboarded repository from the organization portfolio."""
    deleted = await db.delete_repository(ctx.org_id, repo_id)
    if not deleted:
        raise api_error(status.HTTP_404_NOT_FOUND, "Repository not found", "REPO_NOT_FOUND")
    return {"ok": True, "id": repo_id}


@router.get("/api/portfolio")
async def get_org_portfolio(ctx: AuthContext = Depends(get_auth_context)) -> dict[str, object]:
    """Return aggregate PQC readiness portfolio metrics, wave counts, trends, and leaderboard."""
    summary = await db.get_portfolio_summary(ctx.org_id)
    org = summary.get("organization") or {}
    summary["plan_limits"] = get_plan_limits(str(org.get("plan") or ctx.plan))
    return summary
