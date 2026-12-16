"""Production local MCP server built on the official `mcp` Python SDK (`MCPServer`)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer

from quantumpatch_engine import (
    apply_deterministic_tier1_fix,
    apply_policy,
    audit_repo_dependencies,
    build_cbom,
    compute_readiness_score,
    evaluate_gates,
    load_policy,
    probe_tls,
    render_starter_policy_yaml,
    rescore_findings,
    scan_git_diff as engine_scan_git_diff,
    scan_repo_detailed,
    scan_text,
    verify_patch,
)
from quantumpatch_engine.scanner.engine import detect_language
from quantumpatch_engine.scanner.rules import ALGOS
from quantumpatch_engine.schemas import Finding, FixTier, ScanDetail, ScanStatus, Severity
from quantumpatch_engine.tools import safe_resolve_path
from quantumpatch_engine.verifier import make_unified_diff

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
) -> dict[str, Any]:
    """Scan a local repository workspace for quantum-vulnerable cryptography with policy & readiness score."""
    root = Path(workspace_path).resolve()
    if not root.is_dir():
        raise ValueError(f"Workspace directory not found: {workspace_path}")

    policy = await asyncio.to_thread(load_policy, root) if include_policy else await asyncio.to_thread(load_policy, root, None)
    if not include_policy:
        from quantumpatch_engine.policy import PolicyConfig

        policy = PolicyConfig()

    if compliance_profile.strip():
        policy = policy.model_copy(update={"compliance_profile": compliance_profile.strip()})
    if data_shelf_life_years and data_shelf_life_years > 0:
        policy = policy.model_copy(update={"data_shelf_life_years": max(1, min(50, int(data_shelf_life_years)))})

    scan_res = await asyncio.to_thread(scan_repo_detailed, root, 10_000, 10_000)
    raw_findings = [
        c.to_finding(
            "mcp",
            is_false_positive=bool(c.in_comment or c.detector == "mention"),
            base_urgency_score=min(10.0, max(4.0, round(c.vulnerability_score * 0.85, 2))),
            urgency_score=min(10.0, max(4.0, round(c.vulnerability_score * 0.85, 2))),
            exposure_score=7.0 if not c.in_test_file else 3.0,
        )
        for c in scan_res.candidates
    ]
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
        "suppressed_count": len(suppressed),
        "gate": gate.model_dump(),
        "findings": [f.model_dump(mode="json") for f in confirmed],
    }


@mcp.tool()
async def scan_file(workspace_path: str, file_path: str) -> dict[str, Any]:
    """Scan a single path-jailed file inside a workspace for weak or quantum-vulnerable crypto."""
    root = Path(workspace_path).resolve()
    target = safe_resolve_path(root, file_path)
    if not target.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")
    rel = target.relative_to(root).as_posix()
    text = await asyncio.to_thread(target.read_text, encoding="utf-8", errors="replace")
    lang = detect_language(target) or "unknown"
    candidates = await asyncio.to_thread(scan_text, rel, text, lang, False)
    return {
        "file_path": rel,
        "language": lang,
        "findings_count": len(candidates),
        "findings": [c.model_dump() for c in candidates],
    }


@mcp.tool()
async def scan_git_diff(workspace_path: str, diff_ref: str = "HEAD") -> dict[str, Any]:
    """Scan only lines added or modified relative to a git ref (e.g. 'HEAD' or 'origin/main...HEAD')."""
    root = Path(workspace_path).resolve()
    res = await asyncio.to_thread(engine_scan_git_diff, root, diff_ref, 10_000, 10_000)
    return {
        "workspace_path": str(root),
        "diff_ref": diff_ref,
        "files_scanned": res.files_scanned,
        "total_candidates": res.total_candidates,
        "findings": [c.model_dump() for c in res.candidates if not c.in_comment],
    }


@mcp.tool()
async def suggest_and_verify_fix(
    workspace_path: str,
    file_path: str,
    algorithm: str,
    patched_content: str = "",
    apply: bool = False,
) -> dict[str, Any]:
    """Generate and self-verify a PQC fix. Tier-2 asymmetric migrations are NEVER auto-applied."""
    root = Path(workspace_path).resolve()
    target = safe_resolve_path(root, file_path)
    if not target.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")
    rel = target.relative_to(root).as_posix()
    original = await asyncio.to_thread(target.read_text, encoding="utf-8", errors="replace")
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

    candidate_text = patched_content if patched_content else apply_deterministic_tier1_fix(original, algorithm)
    finding = Finding(
        id="mcp-fix",
        scan_id="mcp",
        file_path=rel,
        line_start=1,
        line_end=1,
        language=lang,
        algorithm=algorithm,
        standard_ref=standard_ref,
        severity=Severity.HIGH,
        fix_tier=FixTier.TIER_1_AUTO,
        recommended_target=recommended_target,
    )
    outcome = await verify_patch(root, finding, candidate_text, apply=apply)
    return {
        "file_path": rel,
        "algorithm": algorithm,
        "fix_tier": FixTier.TIER_1_AUTO.value,
        "recommended_target": recommended_target,
        "standard_ref": standard_ref,
        "applied": outcome.applied,
        "auto_apply_blocked": False,
        "syntax_ok": outcome.verification.syntax_ok,
        "rescan_clean": outcome.verification.rescan_clean,
        "errors": outcome.verification.errors,
        "patch_diff": outcome.patch_diff,
    }


@mcp.tool()
async def generate_cbom(
    workspace_path: str,
    repo_url: str = "",
    compliance_profile: str = "NIST_PQC",
    data_shelf_life_years: int = 10,
) -> dict[str, Any]:
    """Generate a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) for a local workspace."""
    root = Path(workspace_path).resolve()
    if not root.is_dir():
        raise ValueError(f"Workspace directory not found: {workspace_path}")
    scan_res = await asyncio.to_thread(scan_repo_detailed, root, 10_000, 10_000)
    findings = rescore_findings(
        [c.to_finding("mcp") for c in scan_res.candidates if not c.in_comment],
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
    from quantumpatch_engine.llm.prompts import CRYPTO_TARGET_MATRIX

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


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
