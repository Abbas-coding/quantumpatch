"""Production MCP server built on the official `mcp` Python SDK (`MCPServer`).

Supports both local ``stdio`` transport (default) and authenticated ``streamable-http``
transport for shared team deployments.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from quantumpatch_engine import (
    ALGOS,
    CRYPTO_TARGET_MATRIX,
    Finding,
    FixTier,
    PolicyConfig,
    ScanDetail,
    ScanStatus,
    Severity,
    apply_deterministic_tier1_fix,
    apply_policy,
    audit_repo_dependencies,
    build_cbom,
    classify_data_impact,
    codemod_fix,
    compute_readiness_score,
    detect_language,
    detect_test_layout,
    docker_available,
    evaluate_gates,
    load_policy,
    make_unified_diff,
    probe_tls,
    render_starter_policy_yaml,
    rescore_findings,
    run_sandbox,
    safe_resolve_path,
    scan_git_diff as engine_scan_git_diff,
    scan_repo_detailed,
    scan_text,
    verify_patch,
)
from quantumpatch_mcp.http_auth import (
    APIKeyAuthMiddleware,
    APIKeyVerifier,
    BackendAPIKeyVerifier,
    validate_http_config,
)

mcp = MCPServer("quantumpatch")


def _lookup_algo_info(algorithm: str):
    if algorithm in ALGOS:
        return ALGOS[algorithm]
    low = algorithm.strip().lower()
    for key, info in ALGOS.items():
        if key.lower() == low:
            return info
    return None


def _is_tier2_algorithm(algorithm: str) -> bool:
    info = _lookup_algo_info(algorithm)
    if info is not None:
        return info.fix_tier == FixTier.TIER_2_REVIEW.value
    upper = algorithm.upper()
    return any(tok in upper for tok in ("RSA", "ECDSA", "ECDH", "DSA", "DH", "ED25519", "RS256", "ES256", "JWT"))


@mcp.tool()
async def scan_workspace(
    workspace_path: str,
    compliance_profile: str = "",
    data_shelf_life_years: int = 0,
    include_policy: bool = True,
    include_noise: bool = False,
) -> dict[str, Any]:
    """Scan a local repository workspace for quantum-vulnerable cryptography with policy & readiness score."""
    root = Path(workspace_path).resolve()
    if not root.is_dir():
        raise ValueError(f"Workspace directory not found: {workspace_path}")

    policy = await asyncio.to_thread(load_policy, root) if include_policy else PolicyConfig()

    if compliance_profile.strip():
        policy = policy.model_copy(update={"compliance_profile": compliance_profile.strip()})
    if data_shelf_life_years and data_shelf_life_years > 0:
        policy = policy.model_copy(update={"data_shelf_life_years": max(1, min(50, int(data_shelf_life_years)))})

    scan_res = await asyncio.to_thread(scan_repo_detailed, root, 10_000, 10_000)
    noise_hidden = 0
    raw_findings: list[Finding] = []
    for c in scan_res.candidates:
        if c.likely_noise and not include_noise:
            noise_hidden += 1
            continue
        raw_findings.append(
            c.to_finding(
                "mcp",
                is_false_positive=bool(c.in_comment or c.detector == "mention"),
                base_urgency_score=min(10.0, max(4.0, round(c.vulnerability_score * 0.85, 2))),
                urgency_score=min(10.0, max(4.0, round(c.vulnerability_score * 0.85, 2))),
                exposure_score=7.0 if not c.in_test_file else 3.0,
            )
        )
    findings, suppressed = apply_policy(raw_findings, policy)
    score = compute_readiness_score(findings, exclude_verified_fixes=False)
    gate = evaluate_gates(findings, readiness_score=score, policy=policy, is_diff_mode=False, suppressed_count=len(suppressed))
    confirmed = [f for f in findings if not f.is_false_positive]
    return {
        "workspace_path": str(root),
        "compliance_profile": policy.compliance_profile,
        "data_shelf_life_years": policy.data_shelf_life_years,
        "readiness_score": score,
        "files_scanned": scan_res.files_scanned,
        "confirmed_count": len(confirmed),
        "tier1_count": sum(1 for f in confirmed if f.fix_tier == FixTier.TIER_1_AUTO),
        "tier2_count": sum(1 for f in confirmed if f.fix_tier == FixTier.TIER_2_REVIEW),
        "tier2c_count": sum(1 for f in confirmed if f.data_impact in {"stored", "external"}),
        "suppressed_count": len(suppressed),
        "noise_hidden_count": noise_hidden,
        "test_paths": dict(scan_res.test_paths),
        "gate": gate.model_dump(),
        "findings": [f.model_dump(mode="json") for f in confirmed],
    }


@mcp.tool()
async def scan_file(
    workspace_path: str,
    file_path: str,
    include_noise: bool = False,
) -> dict[str, Any]:
    """Scan a single path-jailed file inside a workspace for weak or quantum-vulnerable crypto."""
    root = Path(workspace_path).resolve()
    target = safe_resolve_path(root, file_path)
    if not target.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")
    rel = target.relative_to(root).as_posix()
    text = await asyncio.to_thread(target.read_text, encoding="utf-8", errors="replace")
    lang = detect_language(target) or "unknown"
    layout = await asyncio.to_thread(detect_test_layout, root)
    candidates = await asyncio.to_thread(scan_text, rel, text, lang, include_mentions=False, test_layout=layout)
    noise_hidden = sum(1 for c in candidates if c.likely_noise and not include_noise)
    visible = [c for c in candidates if include_noise or not c.likely_noise]
    return {
        "file_path": rel,
        "language": lang,
        "findings_count": len(visible),
        "tier2c_count": sum(1 for c in visible if c.data_impact in {"stored", "external"}),
        "noise_hidden_count": noise_hidden,
        "findings": [c.model_dump() for c in visible],
    }


@mcp.tool()
async def scan_git_diff(
    workspace_path: str,
    diff_ref: str = "HEAD",
    include_noise: bool = False,
) -> dict[str, Any]:
    """Scan only lines added or modified relative to a git ref (e.g. 'HEAD' or 'origin/main...HEAD')."""
    root = Path(workspace_path).resolve()
    res = await asyncio.to_thread(engine_scan_git_diff, root, diff_ref, 10_000, 10_000)
    non_comment = [c for c in res.candidates if not c.in_comment]
    noise_hidden = sum(1 for c in non_comment if c.likely_noise and not include_noise)
    visible = [c for c in non_comment if include_noise or not c.likely_noise]
    return {
        "workspace_path": str(root),
        "diff_ref": diff_ref,
        "files_scanned": res.files_scanned,
        "total_candidates": res.total_candidates,
        "tier2c_count": sum(1 for c in visible if c.data_impact in {"stored", "external"}),
        "noise_hidden_count": noise_hidden,
        "findings": [c.model_dump() for c in visible],
    }


@mcp.tool()
async def suggest_and_verify_fix(
    workspace_path: str,
    file_path: str,
    algorithm: str,
    patched_content: str = "",
    apply: bool = False,
    line_start: int = 0,
    fingerprint: str = "",
    sandbox: bool = False,
) -> dict[str, Any]:
    """Generate and self-verify a PQC fix. Tier-2 and Tier-2c (stored/external data impact) are NEVER auto-applied."""
    root = Path(workspace_path).resolve()
    target = safe_resolve_path(root, file_path)
    if not target.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")
    rel = target.relative_to(root).as_posix()
    original_bytes = await asyncio.to_thread(target.read_bytes)
    original = original_bytes.decode("utf-8", errors="replace")
    lang = detect_language(target) or "unknown"
    info = _lookup_algo_info(algorithm)
    is_tier2 = _is_tier2_algorithm(algorithm)

    recommended_target = info.recommended_target if info else (
        "ML-KEM-768 / ML-DSA-65 (NIST FIPS 203/204)" if is_tier2 else "SHA-256 / AES-256-GCM / TLS 1.3"
    )
    standard_ref = info.standard_ref if info else "NIST IR 8547"

    if is_tier2:
        diff = make_unified_diff(original, patched_content, rel) if patched_content else ""
        return {
            "file_path": rel,
            "algorithm": algorithm,
            "fix_tier": FixTier.TIER_2_REVIEW.value,
            "recommended_target": recommended_target,
            "standard_ref": standard_ref,
            "applied": False,
            "auto_apply_blocked": bool(apply),
            "message": "Tier-2 asymmetric migrations require architectural review and are never auto-applied.",
            "patch_diff": diff,
        }

    codemod_rule = ""
    codemod_summary = ""
    decline_reason = ""
    migration_plan = ""
    effective_line = line_start if line_start > 0 else 1

    if patched_content:
        impact = await asyncio.to_thread(
            classify_data_impact,
            original,
            algorithm=algorithm,
            language=lang,
            line_start=effective_line,
            file_path=rel,
            repo_root=root,
        )
        if impact.kind in {"stored", "external"}:
            diff = make_unified_diff(original, patched_content, rel)
            return {
                "file_path": rel,
                "algorithm": algorithm,
                "fix_tier": FixTier.TIER_2_REVIEW.value,
                "tier2c": True,
                "data_impact": impact.kind,
                "data_impact_reason": impact.reason,
                "data_impact_plan": impact.plan,
                "migration_plan": impact.plan,
                "recommended_target": recommended_target,
                "standard_ref": standard_ref,
                "applied": False,
                "auto_apply_blocked": bool(apply),
                "codemod_applied": False,
                "decline_reason": f"Tier-2c, existing data depends on it: {impact.reason}",
                "syntax_ok": True,
                "rescan_clean": False,
                "errors": [f"Tier-2c, existing data depends on it: {impact.reason}"],
                "patch_diff": diff,
            }
        candidate_text = patched_content
    elif line_start > 0:
        cm = await asyncio.to_thread(
            codemod_fix,
            original,
            algorithm=algorithm,
            language=lang,
            line_start=line_start,
            file_path=rel,
            fingerprint=fingerprint,
            repo_root=root,
        )
        if not cm.applied:
            impact = await asyncio.to_thread(
                classify_data_impact,
                original,
                algorithm=algorithm,
                language=lang,
                line_start=line_start,
                file_path=rel,
                repo_root=root,
            )
            plan = cm.migration_plan or impact.plan
            is_tier2c = bool(plan) or impact.kind in {"stored", "external"}
            return {
                "file_path": rel,
                "algorithm": algorithm,
                "fix_tier": FixTier.TIER_2_REVIEW.value if is_tier2c else FixTier.TIER_1_AUTO.value,
                "tier2c": is_tier2c,
                "data_impact": impact.kind,
                "data_impact_reason": impact.reason,
                "data_impact_plan": plan,
                "migration_plan": plan,
                "recommended_target": recommended_target,
                "standard_ref": standard_ref,
                "applied": False,
                "auto_apply_blocked": bool(apply and is_tier2c),
                "codemod_applied": False,
                "decline_reason": cm.reason,
                "syntax_ok": True,
                "rescan_clean": False,
                "errors": [cm.reason] if cm.reason else ["No deterministic codemod available."],
                "patch_diff": "",
            }
        candidate_text = cm.content
        codemod_rule = cm.rule
        codemod_summary = cm.summary
    else:
        layout = await asyncio.to_thread(detect_test_layout, root)
        candidates = await asyncio.to_thread(scan_text, rel, original, lang, include_mentions=False, test_layout=layout)
        matching = [
            c
            for c in candidates
            if not c.in_comment and not c.likely_noise and c.algorithm.lower() == algorithm.strip().lower()
        ]
        if matching:
            cur_text = original
            applied_any = False
            rules_used: list[str] = []
            summaries: list[str] = []
            declines: list[str] = []
            plans: list[str] = []
            tier2c_candidate = None
            effective_line = matching[0].line_start
            for cand in matching:
                cm = await asyncio.to_thread(
                    codemod_fix,
                    cur_text,
                    algorithm=cand.algorithm,
                    language=cand.language or lang,
                    line_start=cand.line_start,
                    line_end=cand.line_end,
                    file_path=rel,
                    fingerprint=cand.fingerprint,
                    repo_root=root,
                )
                if cm.applied:
                    cur_text = cm.content
                    applied_any = True
                    if cm.rule:
                        rules_used.append(cm.rule)
                    if cm.summary:
                        summaries.append(cm.summary)
                else:
                    if cm.reason:
                        declines.append(cm.reason)
                    plan = cm.migration_plan or cand.data_impact_plan
                    if plan:
                        plans.append(plan)
                    if cand.data_impact in {"stored", "external"} or cm.migration_plan:
                        tier2c_candidate = tier2c_candidate or cand
            if not applied_any:
                decline_reason = "; ".join(dict.fromkeys(declines)) or "No deterministic codemod available."
                migration_plan = "\n".join(dict.fromkeys(plans))
                is_tier2c = tier2c_candidate is not None or bool(migration_plan)
                return {
                    "file_path": rel,
                    "algorithm": algorithm,
                    "fix_tier": FixTier.TIER_2_REVIEW.value if is_tier2c else FixTier.TIER_1_AUTO.value,
                    "tier2c": is_tier2c,
                    "data_impact": tier2c_candidate.data_impact if tier2c_candidate else "",
                    "data_impact_reason": tier2c_candidate.data_impact_reason if tier2c_candidate else "",
                    "data_impact_plan": migration_plan,
                    "migration_plan": migration_plan,
                    "recommended_target": recommended_target,
                    "standard_ref": standard_ref,
                    "applied": False,
                    "auto_apply_blocked": bool(apply and is_tier2c),
                    "codemod_applied": False,
                    "decline_reason": decline_reason,
                    "syntax_ok": True,
                    "rescan_clean": False,
                    "errors": [decline_reason],
                    "patch_diff": "",
                }
            candidate_text = cur_text
            codemod_rule = ",".join(dict.fromkeys(rules_used))
            codemod_summary = "; ".join(dict.fromkeys(summaries))
        else:
            candidate_text = apply_deterministic_tier1_fix(original, algorithm)

    finding = Finding(
        id="mcp-fix",
        scan_id="mcp",
        file_path=rel,
        line_start=effective_line,
        line_end=effective_line,
        language=lang,
        algorithm=algorithm,
        standard_ref=standard_ref,
        severity=Severity.HIGH,
        fix_tier=FixTier.TIER_1_AUTO,
        recommended_target=recommended_target,
        fingerprint=fingerprint,
    )
    outcome = await verify_patch(root, finding, candidate_text, apply=apply)
    applied = outcome.applied
    reverted_by_sandbox = False
    sandbox_result: dict[str, Any] | None = None

    if sandbox:
        if not apply:
            sandbox_result = {"status": "skipped", "reason": "apply=False writes nothing to build", "checks": []}
        elif not applied:
            sandbox_result = {"status": "skipped", "reason": "fix was not applied", "checks": []}
        else:
            ok, why = await asyncio.to_thread(docker_available)
            if not ok:
                sandbox_result = {"status": "skipped", "reason": why, "checks": []}
            else:
                report = await asyncio.to_thread(run_sandbox, root, [rel])
                sandbox_result = report.to_dict()
                if report.status == "failed":
                    await asyncio.to_thread(target.write_bytes, original_bytes)
                    applied = False
                    reverted_by_sandbox = True

    result: dict[str, Any] = {
        "file_path": rel,
        "algorithm": algorithm,
        "fix_tier": FixTier.TIER_1_AUTO.value,
        "tier2c": False,
        "data_impact": "none",
        "data_impact_reason": "",
        "data_impact_plan": "",
        "migration_plan": migration_plan,
        "recommended_target": recommended_target,
        "standard_ref": standard_ref,
        "applied": applied,
        "auto_apply_blocked": False,
        "reverted_by_sandbox": reverted_by_sandbox,
        "codemod_applied": bool(codemod_rule) or not bool(patched_content),
        "codemod_rule": codemod_rule,
        "codemod_summary": codemod_summary,
        "decline_reason": decline_reason,
        "syntax_ok": outcome.verification.syntax_ok,
        "rescan_clean": outcome.verification.rescan_clean,
        "errors": outcome.verification.errors,
        "patch_diff": outcome.patch_diff,
    }
    if sandbox_result is not None:
        result["sandbox"] = sandbox_result
    return result


@mcp.tool()
async def generate_cbom(
    workspace_path: str,
    repo_url: str = "",
    compliance_profile: str = "NIST_PQC",
    data_shelf_life_years: int = 10,
    include_noise: bool = False,
) -> dict[str, Any]:
    """Generate a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) for a local workspace."""
    root = Path(workspace_path).resolve()
    if not root.is_dir():
        raise ValueError(f"Workspace directory not found: {workspace_path}")
    scan_res = await asyncio.to_thread(scan_repo_detailed, root, 10_000, 10_000)
    findings = rescore_findings(
        [
            c.to_finding("mcp")
            for c in scan_res.candidates
            if not c.in_comment and (include_noise or not c.likely_noise)
        ],
        compliance_profile=compliance_profile,
        data_shelf_life_years=data_shelf_life_years,
    )
    now = datetime.now(timezone.utc).isoformat()
    detail = ScanDetail(
        id="mcp",
        repo_url=repo_url or f"https://github.com/local/{root.name}",
        status=ScanStatus.DONE,
        compliance_profile=compliance_profile,
        data_shelf_life_years=data_shelf_life_years,
        before_score=compute_readiness_score(findings, exclude_verified_fixes=False),
        created_at=now,
        updated_at=now,
        findings=findings,
    )
    return await asyncio.to_thread(build_cbom, detail)


@mcp.tool()
async def audit_crypto_dependencies(workspace_path: str) -> dict[str, Any]:
    """Audit cryptographic manifests and lockfiles in a local workspace for PQC readiness."""
    root = Path(workspace_path).resolve()
    return await asyncio.to_thread(audit_repo_dependencies, "mcp", str(root))


@mcp.tool()
async def probe_tls_endpoint(domain: str, port: int = 443) -> dict[str, Any]:
    """Probe a live domain for TLS 1.3 + hybrid PQC key exchange (X25519MLKEM768) and legacy protocols."""
    return await probe_tls(domain=domain, port=port)


@mcp.resource("quantumpatch://target-matrix")
def get_target_matrix() -> str:
    """Return the locked NIST FIPS 203/204/205 PQC Cryptography Target Matrix."""
    return CRYPTO_TARGET_MATRIX


@mcp.resource("quantumpatch://policy-template")
def get_policy_template() -> str:
    """Return a starter quantumpatch.yaml policy-as-code template."""
    return render_starter_policy_yaml()


@mcp.prompt()
def pqc_audit_pr(workspace_path: str, diff_ref: str = "origin/main...HEAD") -> str:
    """Prompt template guiding a coding agent to run a PQC PR diff audit."""
    return (
        f"Run `scan_git_diff(workspace_path={workspace_path!r}, diff_ref={diff_ref!r})` and "
        "`audit_crypto_dependencies(workspace_path=...)`. "
        "For any Tier-1 findings (MD5, SHA-1, DES/3DES/RC4, AES-ECB, Weak-PRNG, TLS <=1.2), "
        "verify fixes with `suggest_and_verify_fix` before merging. Flag Tier-2 RSA/ECDSA/ECDH/JWT items "
        "for NIST FIPS 203/204 architectural planning."
    )


@mcp.prompt()
def pqc_migration_plan(
    workspace_path: str,
    compliance_profile: str = "NIST_PQC",
    data_shelf_life_years: int = 10,
) -> str:
    """Prompt template guiding a coding agent to build a Wave 1-3 PQC migration plan & CBOM."""
    return (
        f"Run `scan_workspace(workspace_path={workspace_path!r}, compliance_profile={compliance_profile!r}, "
        f"data_shelf_life_years={data_shelf_life_years})` and `generate_cbom(workspace_path={workspace_path!r})`. "
        "Summarize Wave 1 safe auto-fixes separately from Wave 2/3 Tier-2 ML-KEM-768 and ML-DSA-65 migrations."
    )


async def _healthz(_request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok", "service": "quantumpatch-mcp", "transport": "streamable-http"})


def _build_transport_security(allowed_hosts: list[str] | None) -> TransportSecuritySettings | None:
    if not allowed_hosts:
        return None
    cleaned = [h.strip() for h in allowed_hosts if h.strip()]
    if not cleaned:
        return None
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=cleaned,
    )


def build_streamable_http_app(
    *,
    host: str = "127.0.0.1",
    streamable_http_path: str = "/mcp",
    backend_url: str = "",
    allow_unauthenticated_local: bool = False,
    stateless_http: bool = False,
    json_response: bool = False,
    allowed_hosts: list[str] | None = None,
    verifier: APIKeyVerifier | None = None,
) -> Any:
    """Build the Streamable HTTP ASGI application with mandatory API-key auth (unless local dev flag is set)."""
    if verifier is None:
        normalized_url = validate_http_config(
            host=host,
            backend_url=backend_url,
            allow_unauthenticated_local=allow_unauthenticated_local,
        )
    else:
        normalized_url = backend_url.strip().rstrip("/")

    starlette_app = mcp.streamable_http_app(
        streamable_http_path=streamable_http_path,
        json_response=json_response,
        stateless_http=stateless_http,
        transport_security=_build_transport_security(allowed_hosts),
        host=host,
    )
    starlette_app.routes.append(Route("/healthz", _healthz, methods=["GET"]))

    if allow_unauthenticated_local and verifier is None:
        return starlette_app

    active_verifier = verifier or BackendAPIKeyVerifier(normalized_url)
    return APIKeyAuthMiddleware(starlette_app, active_verifier)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="quantumpatch-mcp",
        description="QuantumPatch Model Context Protocol (MCP) server (stdio default, optional streamable HTTP).",
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http"),
        default="stdio",
        help="MCP transport to serve (default: stdio).",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host for streamable-http transport (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8001,
        help="Bind port for streamable-http transport (default: 8001).",
    )
    parser.add_argument(
        "--path",
        default="/mcp",
        help="HTTP endpoint path for streamable-http transport (default: /mcp).",
    )
    parser.add_argument(
        "--backend-url",
        default=os.environ.get("QP_BACKEND_URL", ""),
        help="QuantumPatch backend base URL used to validate X-API-Key tokens (default: $QP_BACKEND_URL).",
    )
    parser.add_argument(
        "--stateless",
        action="store_true",
        help="Run streamable-http in stateless mode (no server-side MCP session state).",
    )
    parser.add_argument(
        "--json-response",
        action="store_true",
        help="Return application/json instead of SSE streams for streamable-http responses.",
    )
    parser.add_argument(
        "--allowed-hosts",
        default="",
        help="Comma-separated Host headers allowed by DNS-rebinding protection (e.g. mcp.example.com:443).",
    )
    parser.add_argument(
        "--allow-unauthenticated-local",
        action="store_true",
        help="DEV ONLY: disable API-key auth in streamable-http mode (refused unless --host is loopback).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    if args.transport == "stdio":
        mcp.run(transport="stdio")
        return

    allowed_hosts = [h.strip() for h in args.allowed_hosts.split(",") if h.strip()] if args.allowed_hosts else None
    try:
        app = build_streamable_http_app(
            host=args.host,
            streamable_http_path=args.path,
            backend_url=args.backend_url,
            allow_unauthenticated_local=args.allow_unauthenticated_local,
            stateless_http=args.stateless,
            json_response=args.json_response,
            allowed_hosts=allowed_hosts,
        )
    except ValueError as exc:
        sys.stderr.write(f"quantumpatch-mcp: error: {exc}\n")
        raise SystemExit(2) from exc

    import uvicorn

    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
