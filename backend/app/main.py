"""FastAPI entrypoint for the QuantumPatch backend.

Implements all locked Step 4 API contracts, Emit-and-Persist SSE streaming with
SQLite replay, LangGraph Graph 1 & Graph 2 triggers, and additive stretch routes.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import uuid
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field

from app.auth import AuthContext, get_auth_context, require_role
from app.db import (
    DEFAULT_ORG_ID,
    apply_suppressions_to_findings,
    create_api_key as db_create_api_key,
    create_org as db_create_org,
    create_scan as db_create_scan,
    create_suppression as db_create_suppression,
    delete_repository as db_delete_repository,
    delete_suppression as db_delete_suppression,
    delete_tls_endpoint as db_delete_tls_endpoint,
    emit_event,
    get_installation_by_github_id as db_get_installation_by_github_id,
    get_org as db_get_org,
    get_org_monthly_spend_usd as db_get_org_monthly_spend_usd,
    get_portfolio_summary as db_get_portfolio_summary,
    get_scan as db_get_scan,
    get_tls_endpoint as db_get_tls_endpoint,
    init_db,
    list_api_keys as db_list_api_keys,
    list_repositories as db_list_repositories,
    list_scans,
    list_suppressions as db_list_suppressions,
    list_tls_endpoints as db_list_tls_endpoints,
    list_tls_probes as db_list_tls_probes,
    list_trace_events as db_list_trace_events,
    revoke_api_key as db_revoke_api_key,
    save_findings as db_save_findings,
    subscribe as db_subscribe,
    unsubscribe as db_unsubscribe,
    update_org_billing as db_update_org_billing,
    update_scan as db_update_scan,
    upsert_repository as db_upsert_repository,
    upsert_tls_endpoint as db_upsert_tls_endpoint,
    upsert_vcs_installation as db_upsert_vcs_installation,
)
from app.github_pr import create_pull_request
from app.graphs import refine_finding_patch, run_fix_pipeline, run_scan_pipeline
from app.models import compute_finding_fingerprint
from app.queue import JobQueue
from app.quotas import check_llm_budget, check_repo_quota, get_plan_limits, list_plans
from app.rate_limit import limit_requests
from app.schemas import (
    APIError,
    CBOMResponse,
    CIConfigResponse,
    Finding,
    FixAcceptedResponse,
    GitHubPRRequest,
    GitHubPRResponse,
    ProfileUpdateRequest,
    RefineFindingRequest,
    ScanCreateRequest,
    ScanCreateResponse,
    ScanDetail,
    ScanStatus,
    ScanSummary,
    TLSCheckRequest,
    TLSProbeResult,
    TraceEvent,
    TraceEventType,
)
from app.tls_probe import probe_tls
from app.vcs.github_app import GitHubAppProvider
from quantumpatch_engine.cbom import generate_cbom
from quantumpatch_engine.llm import CostTelemetry, LLMRouter
from quantumpatch_engine.report import build_executive_report
from quantumpatch_engine.scanner import audit_repo_dependencies, validate_github_repo_url
from quantumpatch_engine.scoring import compute_readiness_score, rescore_findings

logger = logging.getLogger("quantumpatch")

# Keep strong references to background scan tasks so Python GC never cancels them
_background_tasks: set[asyncio.Task] = set()


# Scan ids with a fix pipeline currently running in this process (double-run guard)
_fixing_scans: set[str] = set()


def _track_task(coro) -> asyncio.Task:
    task = asyncio.create_task(coro)
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)
    return task


def _api_error(status_code: int, detail: str, code: str) -> HTTPException:
    return HTTPException(status_code=status_code, detail={"detail": detail, "code": code})


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await init_db()
    yield
    for task in list(_background_tasks):
        task.cancel()


app = FastAPI(
    title="QuantumPatch API",
    version="1.0.0",
    description="Post-Quantum Cryptography readiness, AI triage, and self-verifying remediation API.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        origin.strip()
        for origin in os.getenv("ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000").split(",")
        if origin.strip() and "*" not in origin
    ],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(HTTPException)
async def http_exception_handler(_request: Request, exc: HTTPException) -> JSONResponse:
    """Guarantee consistent {"detail", "code"} error payloads and preserve headers (e.g. Retry-After)."""
    if isinstance(exc.detail, dict) and "detail" in exc.detail and "code" in exc.detail:
        payload = exc.detail
    else:
        payload = APIError(detail=str(exc.detail), code=f"HTTP_{exc.status_code}").model_dump()
    return JSONResponse(status_code=exc.status_code, content=payload, headers=exc.headers)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
    first_err = exc.errors()[0] if exc.errors() else {"msg": "Invalid request payload"}
    loc = ".".join(str(p) for p in first_err.get("loc", []))
    msg = f"{loc}: {first_err.get('msg')}" if loc else str(first_err.get("msg"))
    payload = APIError(detail=msg, code="VALIDATION_ERROR").model_dump()
    return JSONResponse(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, content=payload)


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.exception("Unhandled error on %s %s", request.method, request.url.path, exc_info=exc)
    payload = APIError(detail="Internal server error", code="INTERNAL_ERROR").model_dump()
    return JSONResponse(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, content=payload)


@app.get("/")
@app.get("/health")
@app.get("/api/health")
async def health() -> dict[str, object]:
    router = LLMRouter()
    return {
        "status": "ok",
        "service": "quantumpatch-backend",
        "llm_configured": router.is_configured,
        "fast_model": router.config.fast_model,
        "strong_model": router.config.strong_model,
    }


# =============================================================================
# Core Locked Endpoints (Step 4)
# =============================================================================

@app.post(
    "/api/scans",
    response_model=ScanCreateResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(limit_requests("scans", "RATE_LIMIT_SCANS_PER_MIN", 10))],
)
async def create_scan(
    body: ScanCreateRequest,
    ctx: AuthContext = Depends(require_role("owner", "admin", "developer")),
) -> ScanCreateResponse:
    """Launch Graph 1 (Scan & Plan) asynchronously and return 202 {scan_id, status}."""
    try:
        repo_url = validate_github_repo_url(body.repo_url)
    except ValueError as exc:
        raise _api_error(status.HTTP_400_BAD_REQUEST, str(exc), "INVALID_REPO_URL") from exc

    await check_llm_budget(ctx.org_id)

    scan_id = uuid.uuid4().hex[:12]
    await db_create_scan(
        scan_id=scan_id,
        repo_url=repo_url,
        compliance_profile=body.compliance_profile,
        data_shelf_life_years=body.data_shelf_life_years,
        org_id=ctx.org_id,
    )
    job_queue = JobQueue()
    enqueued = False
    if job_queue.is_redis_enabled:
        enqueued = await job_queue.enqueue(
            "scan",
            {
                "scan_id": scan_id,
                "repo_url": repo_url,
                "compliance_profile": body.compliance_profile,
                "data_shelf_life_years": body.data_shelf_life_years,
            },
        )
    if not enqueued:
        _track_task(
            run_scan_pipeline(
                scan_id=scan_id,
                repo_url=repo_url,
                compliance_profile=body.compliance_profile,
                data_shelf_life_years=body.data_shelf_life_years,
            )
        )
    return ScanCreateResponse(scan_id=scan_id, status=ScanStatus.QUEUED)


@app.get("/api/scans", response_model=list[ScanSummary])
async def get_scans(ctx: AuthContext = Depends(get_auth_context)) -> list[ScanSummary]:
    """Return scan history ordered newest-first for launcher & instant SQLite replay."""
    return await list_scans(limit=50, org_id=ctx.org_id)


@app.get("/api/scans/compare")
async def compare_scans(
    a: str = Query(..., description="First scan_id"),
    b: str = Query(..., description="Second scan_id"),
    ctx: AuthContext = Depends(get_auth_context),
) -> dict[str, object]:
    """Compare two scans side-by-side (readiness scores, finding deltas, FP %, cost, latency)."""
    scan_a = await db_get_scan(a, include_findings=True, org_id=ctx.org_id)
    if not scan_a:
        raise _api_error(status.HTTP_404_NOT_FOUND, f"Scan '{a}' not found", "SCAN_NOT_FOUND")
    scan_b = await db_get_scan(b, include_findings=True, org_id=ctx.org_id)
    if not scan_b:
        raise _api_error(status.HTTP_404_NOT_FOUND, f"Scan '{b}' not found", "SCAN_NOT_FOUND")

    def _side(s: ScanDetail) -> dict[str, object]:
        active = [f for f in s.findings if not f.is_false_positive]
        metrics = s.metrics_json.model_dump() if hasattr(s.metrics_json, "model_dump") else dict(s.metrics_json or {})
        return {
            "id": s.id,
            "repo_url": s.repo_url,
            "compliance_profile": s.compliance_profile,
            "data_shelf_life_years": s.data_shelf_life_years,
            "before_score": s.before_score,
            "after_score": s.after_score,
            "confirmed_findings": len(active),
            "false_positives": len(s.findings) - len(active),
            "algorithms": sorted({f.algorithm for f in active}),
            "metrics": metrics,
        }

    eff_a = scan_a.after_score if scan_a.after_score is not None else (scan_a.before_score or 0.0)
    eff_b = scan_b.after_score if scan_b.after_score is not None else (scan_b.before_score or 0.0)
    return {
        "scan_a": _side(scan_a),
        "scan_b": _side(scan_b),
        "delta": {
            "score_diff": round(eff_b - eff_a, 1),
            "confirmed_diff": len([f for f in scan_b.findings if not f.is_false_positive])
            - len([f for f in scan_a.findings if not f.is_false_positive]),
        },
    }


@app.get("/api/scans/{scan_id}", response_model=ScanDetail)
async def get_scan(scan_id: str, ctx: AuthContext = Depends(get_auth_context)) -> ScanDetail:
    """Return full scan details, readiness scores, measured metrics, waves 1-3, and findings."""
    scan = await db_get_scan(scan_id, include_findings=True, org_id=ctx.org_id)
    if not scan:
        raise _api_error(status.HTTP_404_NOT_FOUND, f"Scan '{scan_id}' not found", "SCAN_NOT_FOUND")
    return scan


def _format_sse(event: TraceEvent) -> str:
    """Emit standard unnamed SSE message frames so native EventSource.onmessage works directly."""
    data = json.dumps(event.model_dump(mode="json"), ensure_ascii=False)
    evt_id = f"id: {event.id}\n" if event.id is not None else ""
    return f"{evt_id}data: {data}\n\n"


@app.get("/api/scans/{scan_id}/stream")
async def stream_scan_events(
    scan_id: str,
    request: Request,
    ctx: AuthContext = Depends(get_auth_context),
) -> StreamingResponse:
    """Emit-and-Persist SSE stream: replays SQLite trace_events first, then streams live updates."""
    scan = await db_get_scan(scan_id, include_findings=True, org_id=ctx.org_id)
    if not scan:
        raise _api_error(status.HTTP_404_NOT_FOUND, f"Scan '{scan_id}' not found", "SCAN_NOT_FOUND")

    raw_last = request.headers.get("last-event-id") or request.query_params.get("after_id") or "0"
    try:
        after_id = int(raw_last)
    except ValueError:
        after_id = 0
    fix_mode = request.query_params.get("mode") == "fix"

    async def event_generator() -> AsyncGenerator[str, None]:
        # Subscribe BEFORE reading SQLite so no live event is missed between replay & live tail
        queue = db_subscribe(scan_id)
        seen_ids: set[int] = set()
        terminal_seen = False
        try:
            # Flush SSE headers immediately through reverse proxies / cloudflared
            yield ": connected\n\n"
            current_now = await db_get_scan(scan_id, include_findings=True)
            is_fixing_now = fix_mode or bool(current_now and current_now.status == ScanStatus.FIXING)
            stored_events = await db_list_trace_events(scan_id)
            for evt in stored_events:
                if evt.id is not None and evt.id <= after_id:
                    seen_ids.add(evt.id)
                    continue
                if evt.id is not None:
                    seen_ids.add(evt.id)
                # When connecting during Graph 2 auto-fix, skip replaying Graph 1's prior scan_complete
                # so native EventSource stays open for live fix_status progress badges.
                if is_fixing_now and evt.event_type == TraceEventType.SCAN_COMPLETE:
                    continue
                yield _format_sse(evt)
                if not is_fixing_now and evt.event_type in (TraceEventType.SCAN_COMPLETE, TraceEventType.ERROR):
                    terminal_seen = True

            # Check current status — if already terminal & replayed (and not fixing), end stream cleanly
            current = await db_get_scan(scan_id, include_findings=True)
            if current and current.status in (ScanStatus.DONE, ScanStatus.ERROR) and terminal_seen and not is_fixing_now:
                return

            while True:
                if await request.is_disconnected():
                    break
                try:
                    evt = await asyncio.wait_for(queue.get(), timeout=15.0)
                except asyncio.TimeoutError:
                    # Keepalive comment keeps cloudflared/ngrok tunnels alive
                    yield ": keepalive\n\n"
                    current = await db_get_scan(scan_id, include_findings=True)
                    if current and current.status in (ScanStatus.DONE, ScanStatus.ERROR):
                        break
                    continue

                if evt.id is not None and evt.id in seen_ids:
                    continue
                if evt.id is not None:
                    seen_ids.add(evt.id)

                yield _format_sse(evt)
                if evt.event_type in (TraceEventType.SCAN_COMPLETE, TraceEventType.ERROR):
                    break
        finally:
            db_unsubscribe(scan_id, queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Content-Type": "text/event-stream; charset=utf-8",
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.get("/api/scans/{scan_id}/events", response_model=list[TraceEvent])
async def poll_scan_events(
    scan_id: str,
    response: Response,
    after_id: int = Query(0),
    ctx: AuthContext = Depends(get_auth_context),
) -> list[TraceEvent]:
    """Polled fallback for the SSE stream: persisted trace events with id > after_id, oldest first."""
    scan = await db_get_scan(scan_id, include_findings=True, org_id=ctx.org_id)
    if not scan:
        raise _api_error(status.HTTP_404_NOT_FOUND, f"Scan '{scan_id}' not found", "SCAN_NOT_FOUND")
    response.headers["Cache-Control"] = "no-store"
    events = await db_list_trace_events(scan_id)
    return [evt for evt in events if evt.id is not None and evt.id > after_id]


async def _run_fix_background(scan_id: str, prev_status: ScanStatus | str) -> None:
    """Execute Graph 2 asynchronously while tracking double-run locks and clean error recovery."""
    try:
        await run_fix_pipeline(scan_id)
    except ValueError as exc:
        logger.warning("Fix precondition failed for scan %s: %s", scan_id, exc)
        await db_update_scan(scan_id, status=prev_status)
    except Exception as exc:
        logger.exception("Fix pipeline failed for scan %s", scan_id, exc_info=exc)
        await db_update_scan(scan_id, status=ScanStatus.ERROR, error_message="Auto-fix pipeline failed")
    finally:
        _fixing_scans.discard(scan_id)


@app.post(
    "/api/scans/{scan_id}/fix",
    response_model=FixAcceptedResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(limit_requests("fixes", "RATE_LIMIT_FIXES_PER_MIN", 10))],
)
async def fix_scan(
    scan_id: str,
    ctx: AuthContext = Depends(require_role("owner", "admin", "developer")),
) -> FixAcceptedResponse:
    """Enqueue LangGraph Graph 2 (Remediate & Self-Verify) and return 202 {scan_id, status: fixing}."""
    scan = await db_get_scan(scan_id, include_findings=True, org_id=ctx.org_id)
    if not scan:
        raise _api_error(status.HTTP_404_NOT_FOUND, f"Scan '{scan_id}' not found", "SCAN_NOT_FOUND")
    if not scan.repo_local_path:
        raise _api_error(
            status.HTTP_400_BAD_REQUEST,
            "Scan repository local path is missing; re-run scan before auto-fix.",
            "FIX_PRECONDITION_FAILED",
        )

    if scan_id in _fixing_scans or scan.status == ScanStatus.FIXING:
        raise _api_error(status.HTTP_409_CONFLICT, "A fix is already running for this scan", "FIX_ALREADY_RUNNING")
    if scan.status in (ScanStatus.QUEUED, ScanStatus.SCANNING, ScanStatus.ANALYZING):
        raise _api_error(
            status.HTTP_409_CONFLICT,
            f"Scan is still {getattr(scan.status, 'value', scan.status)}; wait for it to finish before auto-fix.",
            "SCAN_NOT_READY",
        )

    prev_status = scan.status
    await db_update_scan(scan_id, status=ScanStatus.FIXING)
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
        _track_task(_run_fix_background(scan_id, prev_status))
    return FixAcceptedResponse(scan_id=scan_id, status=ScanStatus.FIXING)


@app.get("/api/scans/{scan_id}/cbom", response_model=CBOMResponse)
async def get_scan_cbom(scan_id: str, ctx: AuthContext = Depends(get_auth_context)) -> CBOMResponse:
    """Return CycloneDX 1.6 CBOM JSON (with nistQuantumSecurityLevel)."""
    scan = await db_get_scan(scan_id, include_findings=True, org_id=ctx.org_id)
    if not scan:
        raise _api_error(status.HTTP_404_NOT_FOUND, f"Scan '{scan_id}' not found", "SCAN_NOT_FOUND")
    cbom = scan.cbom_json
    if not cbom:
        cbom = generate_cbom(scan_id=scan.id, repo_url=scan.repo_url, findings=scan.findings)
        await db_update_scan(scan_id, cbom_json=cbom)
    return CBOMResponse(scan_id=scan_id, cbom=cbom)


@app.post(
    "/api/scans/{scan_id}/pr",
    response_model=GitHubPRResponse,
    dependencies=[Depends(limit_requests("public", "RATE_LIMIT_PUBLIC_PER_MIN", 30))],
)
async def open_scan_pr(
    scan_id: str,
    body: GitHubPRRequest | None = None,
    ctx: AuthContext = Depends(require_role("owner", "admin", "developer")),
) -> GitHubPRResponse:
    """Open a real GitHub Pull Request with verified Tier-1 patches + CBOM summary."""
    scan = await db_get_scan(scan_id, include_findings=True, org_id=ctx.org_id)
    if not scan:
        raise _api_error(status.HTTP_404_NOT_FOUND, f"Scan '{scan_id}' not found", "SCAN_NOT_FOUND")
    req_title = body.title if body else None
    include_patches = body.include_tier_1_patches if body else True
    await emit_event(
        scan_id=scan_id,
        event_type=TraceEventType.TOOL_CALL,
        stage="github_pr",
        tool_name="github_pr",
        message="Opening live GitHub pull request with verified patches & CBOM...",
    )
    try:
        pr_res = await create_pull_request(
            scan,
            GitHubPRRequest(title=req_title, include_tier_1_patches=include_patches),
        )
        pr_data = pr_res.model_dump()
    except NotImplementedError as exc:
        raise _api_error(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc), "PR_MODULE_NOT_READY") from exc
    except Exception as exc:
        err_status = int(getattr(exc, "status_code", status.HTTP_502_BAD_GATEWAY))
        err_code = str(getattr(exc, "code", "GITHUB_PR_ERROR"))
        err_detail = str(getattr(exc, "detail", f"GitHub PR creation failed: {exc}"))
        await emit_event(
            scan_id=scan_id,
            event_type=TraceEventType.ERROR,
            stage="github_pr",
            message=err_detail,
            payload={"code": err_code},
        )
        raise _api_error(err_status, err_detail, err_code) from exc

    pr_url = str(pr_data.get("pr_url") or pr_data.get("html_url") or "")
    branch_name = str(pr_data.get("branch_name") or f"quantumpatch/pqc-{scan_id}")
    pr_title = str(pr_data.get("title") or req_title or f"QuantumPatch: Post-Quantum Security Remediation ({scan_id})")
    if pr_url:
        await db_update_scan(scan_id, pr_url=pr_url)
        await emit_event(
            scan_id=scan_id,
            event_type=TraceEventType.OBSERVATION,
            stage="github_pr",
            tool_name="github_pr",
            message=f"Pull request opened: {pr_url}",
            payload={"pr_url": pr_url, "branch_name": branch_name, "title": pr_title},
        )
    return GitHubPRResponse(scan_id=scan_id, pr_url=pr_url, branch_name=branch_name, title=pr_title)


# =============================================================================
# Optional Stretch Endpoints (Additive Only — Step 4)
# =============================================================================

@app.patch("/api/scans/{scan_id}/profile", response_model=ScanDetail)
async def update_scan_profile(
    scan_id: str,
    body: ProfileUpdateRequest,
    ctx: AuthContext = Depends(require_role("owner", "admin", "developer")),
) -> ScanDetail:
    """Live rescore findings & readiness score when switching NIST/CNSA/EU or shelf-life slider."""
    scan = await db_get_scan(scan_id, include_findings=True, org_id=ctx.org_id)
    if not scan:
        raise _api_error(status.HTTP_404_NOT_FOUND, f"Scan '{scan_id}' not found", "SCAN_NOT_FOUND")

    rescored = rescore_findings(
        scan.findings,
        compliance_profile=body.compliance_profile,
        data_shelf_life_years=body.data_shelf_life_years,
    )
    new_before = compute_readiness_score(rescored, exclude_verified_fixes=False)
    new_after = (
        compute_readiness_score(rescored, exclude_verified_fixes=True)
        if scan.after_score is not None
        else None
    )
    await db_save_findings(scan_id, rescored)
    await db_update_scan(
        scan_id,
        compliance_profile=body.compliance_profile,
        data_shelf_life_years=body.data_shelf_life_years,
        before_score=new_before,
        after_score=new_after,
    )
    updated = await db_get_scan(scan_id, include_findings=True)
    assert updated is not None
    return updated


@app.post(
    "/api/scans/{scan_id}/findings/{finding_id}/refine",
    response_model=Finding,
    dependencies=[Depends(limit_requests("fixes", "RATE_LIMIT_FIXES_PER_MIN", 10))],
)
async def refine_finding(
    scan_id: str,
    finding_id: str,
    body: RefineFindingRequest,
    ctx: AuthContext = Depends(require_role("owner", "admin", "developer")),
) -> Finding:
    """Interactive AI Patch Refiner: updates a single finding's unified diff from user prompt."""
    scan = await db_get_scan(scan_id, include_findings=True, org_id=ctx.org_id)
    if not scan:
        raise _api_error(status.HTTP_404_NOT_FOUND, f"Scan '{scan_id}' not found", "SCAN_NOT_FOUND")
    if not scan.repo_local_path:
        raise _api_error(status.HTTP_400_BAD_REQUEST, "Repository local path unavailable", "REPO_NOT_AVAILABLE")

    target_finding = next((f for f in scan.findings if f.id == finding_id), None)
    if not target_finding:
        raise _api_error(status.HTTP_404_NOT_FOUND, f"Finding '{finding_id}' not found", "FINDING_NOT_FOUND")

    try:
        return await refine_finding_patch(
            scan_id=scan_id,
            finding=target_finding,
            repo_local_path=scan.repo_local_path,
            instruction=body.instruction,
        )
    except Exception as exc:
        logger.exception("Refine patch failed for scan %s finding %s", scan_id, finding_id, exc_info=exc)
        raise _api_error(status.HTTP_500_INTERNAL_SERVER_ERROR, "Patch refinement failed", "REFINE_ERROR") from exc


@app.post(
    "/api/tls-check",
    response_model=TLSProbeResult,
    dependencies=[Depends(limit_requests("public", "RATE_LIMIT_PUBLIC_PER_MIN", 30))],
)
async def tls_check(
    body: TLSCheckRequest,
    ctx: AuthContext = Depends(get_auth_context),
) -> TLSProbeResult:
    """Live TLS Probe (delegates to app.tls_probe backed by quantumpatch_engine.tls)."""
    try:
        result = await probe_tls(domain=body.domain.strip(), port=body.port, org_id=ctx.org_id)
        return TLSProbeResult(**result)
    except NotImplementedError as exc:
        raise _api_error(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc), "TLS_PROBE_NOT_READY") from exc
    except Exception as exc:
        raise _api_error(status.HTTP_502_BAD_GATEWAY, f"TLS probe failed: {exc}", "TLS_PROBE_ERROR") from exc


@app.get("/api/tls-probes", response_model=list[TLSProbeResult])
async def get_tls_probes(
    limit: int = Query(default=30, ge=1, le=100),
    ctx: AuthContext = Depends(get_auth_context),
) -> list[TLSProbeResult]:
    """Return recent persisted live TLS probes from SQLite tls_probes."""
    return await db_list_tls_probes(limit=limit, org_id=ctx.org_id)


@app.get("/api/scans/{scan_id}/dependencies")
async def get_scan_dependencies(scan_id: str, ctx: AuthContext = Depends(get_auth_context)) -> dict[str, object]:
    """Audit cryptographic manifests & lockfiles inside the scanned repo for PQC readiness."""
    scan = await db_get_scan(scan_id, include_findings=True, org_id=ctx.org_id)
    if not scan:
        raise _api_error(status.HTTP_404_NOT_FOUND, f"Scan '{scan_id}' not found", "SCAN_NOT_FOUND")
    return await asyncio.to_thread(audit_repo_dependencies, scan_id, scan.repo_local_path)


@app.get("/api/scans/{scan_id}/report")
async def get_scan_report(
    scan_id: str,
    format: str = Query(default="json", pattern="^(json|markdown)$"),
    ctx: AuthContext = Depends(get_auth_context),
) -> object:
    """Export Executive PQC Readiness & Mosca HNDL Report (JSON or downloadable Markdown)."""
    scan = await db_get_scan(scan_id, include_findings=True, org_id=ctx.org_id)
    if not scan:
        raise _api_error(status.HTTP_404_NOT_FOUND, f"Scan '{scan_id}' not found", "SCAN_NOT_FOUND")
    dep_audit = await asyncio.to_thread(audit_repo_dependencies, scan_id, scan.repo_local_path)
    report = build_executive_report(scan, dep_audit=dep_audit)
    if format == "markdown":
        return Response(
            content=str(report["markdown"]),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="quantumpatch-{scan_id}.md"'},
        )
    return report


class AskScanRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=1000)


@app.post(
    "/api/scans/{scan_id}/ask",
    dependencies=[Depends(limit_requests("public", "RATE_LIMIT_PUBLIC_PER_MIN", 30))],
)
async def ask_scan_assistant(
    scan_id: str,
    body: AskScanRequest,
    ctx: AuthContext = Depends(get_auth_context),
) -> dict[str, object]:
    """Answer PQC readiness, HNDL, or migration priority questions grounded in the scan data."""
    from langchain_core.messages import HumanMessage, SystemMessage

    scan = await db_get_scan(scan_id, include_findings=True, org_id=ctx.org_id)
    if not scan:
        raise _api_error(status.HTTP_404_NOT_FOUND, f"Scan '{scan_id}' not found", "SCAN_NOT_FOUND")

    dep_audit = await asyncio.to_thread(audit_repo_dependencies, scan_id, scan.repo_local_path)
    report = build_executive_report(scan, dep_audit=dep_audit)
    active = [f for f in scan.findings if not f.is_false_positive]
    fps = [f for f in scan.findings if f.is_false_positive]
    citations = [f"{f.file_path}:{f.line_start} ({f.algorithm})" for f in active[:8]]

    findings_ctx = "\n".join(
        f"- [{f.fix_tier.value}|Wave {f.migration_wave}|risk={f.risk_score}] {f.algorithm} at {f.file_path}:{f.line_start} -> {f.recommended_target}: {f.ai_reasoning[:160]}"
        for f in active[:15]
    )
    context_pack = (
        f"Repo: {scan.repo_url}\n"
        f"Profile: {scan.compliance_profile} (shelf-life {scan.data_shelf_life_years} yrs)\n"
        f"Scores: before={scan.before_score}, after={scan.after_score}\n"
        f"Mosca HNDL: {report['mosca']['verdict']}\n"
        f"Confirmed findings ({len(active)}), False positives dismissed ({len(fps)}):\n{findings_ctx}\n"
        f"Dependency summary: {dep_audit['summary']}"
    )

    router = LLMRouter()
    telemetry = CostTelemetry()
    answer = ""
    if router.is_configured:
        try:
            resp = await router.fast(temperature=0.1).ainvoke(
                [
                    SystemMessage(
                        content="You are QuantumPatch PQC Advisor. Answer the user's question concisely in 3-5 sentences, citing exact file:line findings, NIST FIPS 203/204/205 targets, and Mosca HNDL facts from the provided scan context."
                    ),
                    HumanMessage(content=f"Scan Context:\n{context_pack}\n\nQuestion: {body.question.strip()}"),
                ]
            )
            telemetry.record_response(resp, tier="fast", router=router, label=f"ask:{scan_id}")
            raw = resp.content
            answer = raw if isinstance(raw, str) else str(raw)
        except Exception:
            answer = ""

    if not answer.strip():
        tier1_n = sum(1 for f in active if f.fix_tier.value == "tier_1_auto")
        tier2_n = len(active) - tier1_n
        answer = (
            f"Readiness is currently {scan.after_score or scan.before_score}/100 under {scan.compliance_profile}. "
            f"{report['mosca']['verdict']} "
            f"There are {tier1_n} Tier-1 auto-fixable findings (Wave 1) and {tier2_n} Tier-2 architectural migrations (Waves 2-3), "
            f"with {len(fps)} false positives already filtered."
        )

    return {
        "scan_id": scan_id,
        "question": body.question.strip(),
        "answer": answer.strip(),
        "citations": citations,
        "cost_usd": telemetry.total_cost_usd,
    }


@app.get("/api/scans/{scan_id}/ci-config", response_model=CIConfigResponse)
async def get_ci_config(scan_id: str, ctx: AuthContext = Depends(get_auth_context)) -> CIConfigResponse:
    """Return a ready-to-drop GitHub Actions PQC gate workflow + README readiness badge."""
    scan = await db_get_scan(scan_id, include_findings=True, org_id=ctx.org_id)
    if not scan:
        raise _api_error(status.HTTP_404_NOT_FOUND, f"Scan '{scan_id}' not found", "SCAN_NOT_FOUND")

    score = scan.after_score if scan.after_score is not None else (scan.before_score or 0.0)
    color = "7ee0c3" if score >= 75 else ("e8a948" if score >= 50 else "ff5a6e")
    badge = f"![QuantumPatch Readiness](https://img.shields.io/badge/QuantumPatch_PQC-{score:.0f}%2F100-{color})"
    workflow_yaml = f"""name: QuantumPatch PQC Readiness Gate
on:
  pull_request:
    branches: [ main ]

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  pqc-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          fetch-depth: 0
      - uses: actions/setup-python@v5
        with:
          python-version: "3.13"
      - name: Install QuantumPatch CLI
        run: |
          pip install \\
            "quantumpatch-engine @ git+https://github.com/Abbas-coding/quantumpatch.git#subdirectory=packages/engine" \\
            "quantumpatch-cli @ git+https://github.com/Abbas-coding/quantumpatch.git#subdirectory=packages/cli"
      - name: Run PQC Readiness Scan ({scan.compliance_profile})
        run: |
          quantumpatch scan . \\
            --diff origin/${{{{ github.base_ref }}}}...HEAD \\
            --profile {scan.compliance_profile} \\
            --shelf-life {scan.data_shelf_life_years} \\
            --repo-url "${{{{ github.server_url }}}}/${{{{ github.repository }}}}" \\
            --format sarif \\
            --out quantumpatch-results.sarif \\
            --cbom-out quantumpatch-cbom.json \\
            --fail-on-tier1
      - name: Upload SARIF 2.1.0 to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: quantumpatch-results.sarif
"""
    return CIConfigResponse(scan_id=scan_id, workflow_yaml=workflow_yaml, badge_markdown=badge)


# =============================================================================
# Phase 2 Multi-Tenant SaaS Endpoints (Orgs, RBAC, Quotas, Suppressions, VCS)
# =============================================================================


class CreateOrgRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    slug: str = Field(..., min_length=2, max_length=64, pattern="^[a-z0-9-]+$")
    plan: str = Field(default="free")


class UpdateOrgPlanRequest(BaseModel):
    plan: str = Field(..., pattern="^(free|pro|team|enterprise)$")


class CreateAPIKeyRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    role: str = Field(default="developer", pattern="^(owner|admin|developer|viewer)$")
    scopes: list[str] = Field(default_factory=lambda: ["read", "scan", "fix"])


class OnboardRepoRequest(BaseModel):
    repo_url: str = Field(..., min_length=5, max_length=500)
    full_name: str | None = Field(default=None, max_length=200)
    default_branch: str = Field(default="main", max_length=100)
    is_private: bool = False
    compliance_profile: str = Field(default="NIST_PQC")
    data_shelf_life_years: int = Field(default=10, ge=1, le=50)


class CreateSuppressionRequest(BaseModel):
    file_path: str = Field(..., min_length=1, max_length=500)
    algorithm: str = Field(..., min_length=1, max_length=100)
    kind: str = Field(default="false_positive", pattern="^(false_positive|risk_accepted|wont_fix)$")
    reason: str = Field(default="", max_length=1000)
    repo_id: str | None = None
    fingerprint: str | None = None
    line_start: int = Field(default=1, ge=1)
    expires_at: str | None = None
    scan_id: str | None = None
    finding_id: str | None = None


class CreateTLSEndpointRequest(BaseModel):
    domain: str = Field(..., min_length=2, max_length=255)
    port: int = Field(default=443, ge=1, le=65535)


@app.get("/api/plans")
async def get_available_plans() -> list[dict[str, object]]:
    """Return available workspace plans, repository quotas, and monthly AI budgets."""
    return list_plans()


@app.get("/api/orgs/current")
async def get_current_org(ctx: AuthContext = Depends(get_auth_context)) -> dict[str, object]:
    """Return active organization metadata, plan limits, and monthly AI spend."""
    org = await db_get_org(ctx.org_id)
    if not org:
        raise _api_error(status.HTTP_404_NOT_FOUND, "Organization not found", "ORG_NOT_FOUND")
    spend = await db_get_org_monthly_spend_usd(ctx.org_id)
    return {
        "organization": org,
        "limits": get_plan_limits(str(org["plan"])),
        "monthly_spend_usd": spend,
        "actor": {"role": ctx.role, "auth_method": ctx.auth_method, "actor_id": ctx.actor_id},
    }


@app.post("/api/orgs", status_code=status.HTTP_201_CREATED)
async def create_organization(
    body: CreateOrgRequest,
    _ctx: AuthContext = Depends(require_role("owner", "admin")),
) -> dict[str, object]:
    """Provision a new tenant organization and mint an initial owner API key."""
    if body.plan not in ("free", "pro", "team", "enterprise"):
        raise _api_error(status.HTTP_400_BAD_REQUEST, "Unsupported workspace plan", "INVALID_PLAN")
    try:
        org = await db_create_org(name=body.name.strip(), slug=body.slug.strip(), plan=body.plan)
    except Exception as exc:
        raise _api_error(status.HTTP_409_CONFLICT, f"Organization slug already exists: {exc}", "ORG_EXISTS") from exc
    limits = get_plan_limits(str(org["plan"]))
    org = await db_update_org_billing(
        str(org["id"]),
        plan=body.plan,
        monthly_llm_budget_usd=float(limits["monthly_llm_budget_usd"]),
    ) or org
    bootstrap_key = await db_create_api_key(
        org_id=str(org["id"]),
        name="Initial Owner Key",
        role="owner",
        scopes=["*"],
    )
    return {"organization": org, "limits": limits, "api_key": bootstrap_key}


@app.patch("/api/orgs/current/plan")
async def update_current_org_plan(
    body: UpdateOrgPlanRequest,
    ctx: AuthContext = Depends(require_role("owner", "admin")),
) -> dict[str, object]:
    """Switch the active workspace plan tier and apply matching repository/budget quotas."""
    limits = get_plan_limits(body.plan)
    updated = await db_update_org_billing(
        ctx.org_id,
        plan=body.plan,
        monthly_llm_budget_usd=float(limits["monthly_llm_budget_usd"]),
    )
    if not updated:
        raise _api_error(status.HTTP_404_NOT_FOUND, "Organization not found", "ORG_NOT_FOUND")
    return {"organization": updated, "limits": limits}


@app.get("/api/api-keys")
async def list_org_api_keys(
    ctx: AuthContext = Depends(require_role("owner", "admin")),
) -> list[dict[str, object]]:
    """List masked API keys belonging to the current organization."""
    return await db_list_api_keys(ctx.org_id)


@app.post("/api/api-keys", status_code=status.HTTP_201_CREATED)
async def create_org_api_key(
    body: CreateAPIKeyRequest,
    ctx: AuthContext = Depends(require_role("owner", "admin")),
) -> dict[str, object]:
    """Create a scoped RBAC API key (plaintext token returned once at creation)."""
    limits = get_plan_limits(ctx.plan)
    existing_keys = [k for k in await db_list_api_keys(ctx.org_id) if not k.get("revoked_at")]
    if len(existing_keys) >= int(limits["api_keys_limit"]):
        raise _api_error(
            status.HTTP_403_FORBIDDEN,
            f"Active API key limit ({limits['api_keys_limit']}) reached for current plan.",
            "QUOTA_EXCEEDED",
        )
    return await db_create_api_key(
        org_id=ctx.org_id,
        name=body.name.strip(),
        role=body.role,
        scopes=body.scopes,
    )


@app.delete("/api/api-keys/{key_id}")
async def revoke_org_api_key(
    key_id: str,
    ctx: AuthContext = Depends(require_role("owner", "admin")),
) -> dict[str, object]:
    """Revoke an organization API key."""
    revoked = await db_revoke_api_key(ctx.org_id, key_id)
    if not revoked:
        raise _api_error(status.HTTP_404_NOT_FOUND, "API key not found", "API_KEY_NOT_FOUND")
    return {"ok": True, "id": key_id}


@app.get("/api/repos")
async def get_org_repos(ctx: AuthContext = Depends(get_auth_context)) -> list[dict[str, object]]:
    """List onboarded repositories for the active organization."""
    return await db_list_repositories(ctx.org_id)


@app.post("/api/repos", status_code=status.HTTP_201_CREATED)
async def onboard_org_repo(
    body: OnboardRepoRequest,
    ctx: AuthContext = Depends(require_role("owner", "admin", "developer")),
) -> dict[str, object]:
    """Onboard a GitHub repository into the active workspace after validating plan quotas."""
    try:
        repo_url = validate_github_repo_url(body.repo_url)
    except ValueError as exc:
        raise _api_error(status.HTTP_400_BAD_REQUEST, str(exc), "INVALID_REPO_URL") from exc

    derived_name = repo_url.replace("https://github.com/", "").rstrip("/")
    full_name = (body.full_name or derived_name).strip()
    await check_repo_quota(ctx.org_id, is_private=body.is_private, full_name=full_name)
    return await db_upsert_repository(
        org_id=ctx.org_id,
        full_name=full_name,
        repo_url=repo_url,
        default_branch=body.default_branch.strip() or "main",
        is_private=body.is_private,
        compliance_profile=body.compliance_profile,
        data_shelf_life_years=body.data_shelf_life_years,
    )


@app.delete("/api/repos/{repo_id}")
async def remove_org_repo(
    repo_id: str,
    ctx: AuthContext = Depends(require_role("owner", "admin")),
) -> dict[str, object]:
    """Remove an onboarded repository from the organization portfolio."""
    deleted = await db_delete_repository(ctx.org_id, repo_id)
    if not deleted:
        raise _api_error(status.HTTP_404_NOT_FOUND, "Repository not found", "REPO_NOT_FOUND")
    return {"ok": True, "id": repo_id}


@app.get("/api/portfolio")
async def get_org_portfolio(ctx: AuthContext = Depends(get_auth_context)) -> dict[str, object]:
    """Return aggregate PQC readiness portfolio metrics, wave counts, trends, and leaderboard."""
    summary = await db_get_portfolio_summary(ctx.org_id)
    org = summary.get("organization") or {}
    summary["plan_limits"] = get_plan_limits(str(org.get("plan") or ctx.plan))
    return summary


@app.get("/api/suppressions")
async def get_org_suppressions(
    repo_id: str | None = Query(default=None),
    ctx: AuthContext = Depends(get_auth_context),
) -> list[dict[str, object]]:
    """List false-positive / risk-acceptance suppressions for the organization."""
    return await db_list_suppressions(ctx.org_id, repo_id=repo_id)


@app.post("/api/suppressions", status_code=status.HTTP_201_CREATED)
async def create_org_suppression(
    body: CreateSuppressionRequest,
    ctx: AuthContext = Depends(require_role("owner", "admin", "developer")),
) -> dict[str, object]:
    """Create a finding suppression / risk-acceptance record and optionally rescore an active scan."""
    fp = body.fingerprint or compute_finding_fingerprint(body.file_path, body.algorithm, body.line_start)
    created = await db_create_suppression(
        org_id=ctx.org_id,
        file_path=body.file_path.strip(),
        algorithm=body.algorithm.strip(),
        kind=body.kind,
        reason=body.reason.strip(),
        repo_id=body.repo_id,
        fingerprint=fp,
        created_by=ctx.actor_id,
        expires_at=body.expires_at,
    )
    if body.scan_id:
        scan = await db_get_scan(body.scan_id, include_findings=True, org_id=ctx.org_id)
        if scan:
            updated_findings, matched = apply_suppressions_to_findings(
                scan.findings,
                [created],
                only_finding_id=body.finding_id,
            )
            if matched > 0:
                new_before = compute_readiness_score(updated_findings, exclude_verified_fixes=False)
                new_after = (
                    compute_readiness_score(updated_findings, exclude_verified_fixes=True)
                    if scan.after_score is not None
                    else None
                )
                new_cbom = generate_cbom(
                    scan_id=scan.id,
                    repo_url=scan.repo_url,
                    findings=updated_findings,
                    compliance_profile=scan.compliance_profile,
                    data_shelf_life_years=scan.data_shelf_life_years,
                    before_score=new_before,
                    after_score=new_after,
                )
                await db_save_findings(scan.id, updated_findings)
                await db_update_scan(
                    scan.id,
                    before_score=new_before,
                    after_score=new_after,
                    cbom_json=new_cbom,
                )
                created["rescored_scan"] = {
                    "scan_id": scan.id,
                    "before_score": new_before,
                    "after_score": new_after,
                }
    return created


@app.delete("/api/suppressions/{suppression_id}")
async def remove_org_suppression(
    suppression_id: str,
    ctx: AuthContext = Depends(require_role("owner", "admin", "developer")),
) -> dict[str, object]:
    """Delete a suppression record."""
    deleted = await db_delete_suppression(ctx.org_id, suppression_id)
    if not deleted:
        raise _api_error(status.HTTP_404_NOT_FOUND, "Suppression not found", "SUPPRESSION_NOT_FOUND")
    return {"ok": True, "id": suppression_id}


@app.get("/api/tls-endpoints")
async def get_org_tls_endpoints(ctx: AuthContext = Depends(get_auth_context)) -> list[dict[str, object]]:
    """List monitored TLS domains for the active organization."""
    return await db_list_tls_endpoints(ctx.org_id)


@app.post("/api/tls-endpoints", status_code=status.HTTP_201_CREATED)
async def add_org_tls_endpoint(
    body: CreateTLSEndpointRequest,
    ctx: AuthContext = Depends(require_role("owner", "admin", "developer")),
) -> dict[str, object]:
    """Register a TLS domain endpoint for ongoing PQC readiness monitoring."""
    limits = get_plan_limits(ctx.plan)
    existing = await db_list_tls_endpoints(ctx.org_id)
    clean_domain = body.domain.strip().lower()
    already_exists = any(e["domain"] == clean_domain and int(e["port"]) == body.port for e in existing)
    if not already_exists and len(existing) >= int(limits["tls_endpoints_limit"]):
        raise _api_error(
            status.HTTP_403_FORBIDDEN,
            f"Monitored TLS endpoint limit ({limits['tls_endpoints_limit']}) reached for current plan.",
            "QUOTA_EXCEEDED",
        )
    return await db_upsert_tls_endpoint(ctx.org_id, clean_domain, body.port)


@app.delete("/api/tls-endpoints/{endpoint_id}")
async def remove_org_tls_endpoint(
    endpoint_id: str,
    ctx: AuthContext = Depends(require_role("owner", "admin", "developer")),
) -> dict[str, object]:
    """Remove a monitored TLS endpoint."""
    deleted = await db_delete_tls_endpoint(ctx.org_id, endpoint_id)
    if not deleted:
        raise _api_error(status.HTTP_404_NOT_FOUND, "TLS endpoint not found", "TLS_ENDPOINT_NOT_FOUND")
    return {"ok": True, "id": endpoint_id}


@app.post(
    "/api/tls-endpoints/{endpoint_id}/probe",
    response_model=TLSProbeResult,
    dependencies=[Depends(limit_requests("public", "RATE_LIMIT_PUBLIC_PER_MIN", 30))],
)
async def probe_org_tls_endpoint(
    endpoint_id: str,
    ctx: AuthContext = Depends(require_role("owner", "admin", "developer")),
) -> TLSProbeResult:
    """Trigger a live TLS 1.3 / PQC probe for a monitored workspace endpoint and update its posture."""
    ep = await db_get_tls_endpoint(ctx.org_id, endpoint_id)
    if not ep:
        raise _api_error(status.HTTP_404_NOT_FOUND, "TLS endpoint not found", "TLS_ENDPOINT_NOT_FOUND")
    try:
        result = await probe_tls(
            domain=str(ep["domain"]),
            port=int(ep["port"]),
            org_id=ctx.org_id,
            endpoint_id=str(ep["id"]),
        )
        return TLSProbeResult(**result)
    except Exception as exc:
        raise _api_error(status.HTTP_502_BAD_GATEWAY, f"TLS probe failed: {exc}", "TLS_PROBE_ERROR") from exc


@app.post("/api/webhooks/github", status_code=status.HTTP_202_ACCEPTED)
async def github_app_webhook(request: Request) -> dict[str, object]:
    """Handle signed GitHub App webhooks (installation, pull_request, push)."""
    raw_body = await request.body()
    provider = GitHubAppProvider()
    if not provider.webhook_secret:
        raise _api_error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "GITHUB_WEBHOOK_SECRET is not configured",
            "WEBHOOK_SECRET_NOT_CONFIGURED",
        )
    signature = request.headers.get("x-hub-signature-256")
    if not provider.verify_webhook_signature(raw_body, signature):
        raise _api_error(
            status.HTTP_401_UNAUTHORIZED,
            "Invalid GitHub webhook signature",
            "INVALID_WEBHOOK_SIGNATURE",
        )

    event_name = request.headers.get("x-github-event", "ping")
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except ValueError as exc:
        raise _api_error(status.HTTP_400_BAD_REQUEST, "Invalid JSON payload", "INVALID_JSON") from exc

    if event_name == "ping":
        return {"ok": True, "event": "ping"}

    inst_data = payload.get("installation") or {}
    github_inst_id = inst_data.get("id")

    if event_name == "installation":
        if not github_inst_id:
            raise _api_error(status.HTTP_400_BAD_REQUEST, "Missing installation.id", "INVALID_WEBHOOK_PAYLOAD")
        account = inst_data.get("account") or {}
        saved = await db_upsert_vcs_installation(
            installation_id=int(github_inst_id),
            account_login=str(account.get("login") or "unknown"),
            account_type=str(account.get("type") or "Organization"),
            org_id=DEFAULT_ORG_ID,
            provider="github",
        )
        return {"ok": True, "event": "installation", "installation": saved}

    should_scan = (
        (event_name == "pull_request" and payload.get("action") in ("opened", "synchronize", "reopened"))
        or event_name == "push"
    )
    if not should_scan:
        return {"ok": True, "event": event_name, "ignored": True}

    repo_info = payload.get("repository") or {}
    full_name = str(repo_info.get("full_name") or "").strip()
    raw_url = str(repo_info.get("html_url") or (f"https://github.com/{full_name}" if full_name else ""))
    try:
        repo_url = validate_github_repo_url(raw_url)
    except ValueError as exc:
        raise _api_error(status.HTTP_400_BAD_REQUEST, str(exc), "INVALID_REPO_URL") from exc

    org_id = DEFAULT_ORG_ID
    vcs_installation_row_id: str | None = None
    if github_inst_id:
        inst = await db_get_installation_by_github_id(int(github_inst_id))
        if inst:
            org_id = str(inst["org_id"])
            vcs_installation_row_id = str(inst["id"])

    repo_record = await db_upsert_repository(
        org_id=org_id,
        full_name=full_name or repo_url.replace("https://github.com/", ""),
        repo_url=repo_url,
        default_branch=str(repo_info.get("default_branch") or "main"),
        is_private=bool(repo_info.get("private", False)),
        vcs_installation_id=vcs_installation_row_id,
    )

    pr_obj = payload.get("pull_request") or {}
    commit_sha = str((pr_obj.get("head") or {}).get("sha") or payload.get("after") or "") or None
    base_sha = str((pr_obj.get("base") or {}).get("sha") or payload.get("before") or "") or None
    pr_number = int(pr_obj["number"]) if pr_obj.get("number") is not None else None

    scan_id = uuid.uuid4().hex[:12]
    await db_create_scan(
        scan_id=scan_id,
        repo_url=repo_url,
        compliance_profile=str(repo_record.get("compliance_profile") or "NIST_PQC"),
        data_shelf_life_years=int(repo_record.get("data_shelf_life_years") or 10),
        org_id=org_id,
        repo_id=str(repo_record["id"]),
        commit_sha=commit_sha,
        base_sha=base_sha,
        pr_number=pr_number,
        trigger_type=f"github_{event_name}",
    )

    job_queue = JobQueue()
    enqueued = False
    if job_queue.is_redis_enabled:
        enqueued = await job_queue.enqueue(
            "scan",
            {
                "scan_id": scan_id,
                "repo_url": repo_url,
                "compliance_profile": repo_record["compliance_profile"],
                "data_shelf_life_years": repo_record["data_shelf_life_years"],
            },
        )
    if not enqueued:
        _track_task(
            run_scan_pipeline(
                scan_id=scan_id,
                repo_url=repo_url,
                compliance_profile=str(repo_record["compliance_profile"]),
                data_shelf_life_years=int(repo_record["data_shelf_life_years"]),
            )
        )

    return {
        "ok": True,
        "event": event_name,
        "scan_id": scan_id,
        "org_id": org_id,
        "repo_id": repo_record["id"],
        "pr_number": pr_number,
    }

