"""LangGraph Graph 2 — Remediate & Self-Verify Pipeline (POST /api/scans/{id}/fix).

Flow: remediator_node -> verifier_node -> should_retry? (Pass / Retry < 2 / Revert) -> rescore_node
Tier-1 is codemod-first: a deterministic codemod (no AI, $0) is tried first; the AI remediator only
writes a patch when no codemod safely applies, or to fix a patch that failed verification. Without an
LLM key, findings no codemod can fix are marked skipped with the reason.
Guardrails:
- Tier-1 (tier_1_auto) patches are written to temp repo, syntax-checked (py_compile / node --check),
  re-scanned, and reverted cleanly if still failing after max retries.
- Tier-2 (tier_2_review) asymmetric fixes are NEVER auto-applied to disk; only valid difflib diffs
  are produced for human review in diff2html.
"""

from __future__ import annotations

import asyncio
import os
import re
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path

from langchain_core.messages import HumanMessage, SystemMessage
from langgraph.graph import END, START, StateGraph
from quantumpatch_engine.cbom import generate_cbom
from quantumpatch_engine.codemod import codemod_fix, shared_caller_index
from quantumpatch_engine.llm import (
    REFINE_SYSTEM_PROMPT,
    REMEDIATOR_SYSTEM_PROMPT,
    CostTelemetry,
    LLMRouter,
)
from quantumpatch_engine.policy import PolicyConfig, load_policy
from quantumpatch_engine.sandbox import run_sandbox
from quantumpatch_engine.scanner import scan_text
from quantumpatch_engine.schemas import (
    Finding,
    FixTier,
    ScanStatus,
    TraceEventType,
    VerificationResult,
)
from quantumpatch_engine.scoring import (
    compute_readiness_score,
    is_finding_verified_fixed,
)
from quantumpatch_engine.tier2 import assess_tier2, hybrid_kex_fix
from quantumpatch_engine.tools import (
    build_unified_diff,
    safe_resolve_path,
    wrap_untrusted,
)
from quantumpatch_engine.verifier import (
    changed_files,
    patch_adds_weak_crypto,
    patch_scope_problem,
    revert_file,
    verify_file,
)
from quantumpatch_engine.verifier import git_head_text as _git_head_text

from app.db import emit_event, get_scan, save_findings, update_scan
from app.graphs.scan_graph import (
    _content_to_text,
    _deterministic_preview_patch,
    _extract_json_object,
)
from app.graphs.state import FixGraphState
from app.graphs.tier2_agent import (
    remove_saved_change,
    run_in_repo_migrations,
    save_change,
    tier2a_change_id,
)
from app.llm_access import llm_for_scan


def _head_content(repo_local_path: str, file_path: str, fallback_content: str) -> str:
    """Anchor patch baselines to git HEAD when available, falling back to on-disk content."""
    if _git_head_text is not None:
        try:
            head = _git_head_text(repo_local_path, file_path)
            if head is not None:
                return head
        except Exception:
            pass
    return fallback_content


async def _generate_remediated_content(
    finding: Finding,
    original_content: str,
    previous_errors: list[str],
    router: LLMRouter,
    telemetry: CostTelemetry,
    budget_ok: Callable[[], Awaitable[bool]] | None = None,
) -> str:
    """Use LLM_STRONG_MODEL (with windowed patching for >120 line files). Returns the content
    unchanged when no LLM is configured or the model gives no usable patch."""
    if not router.is_configured or (budget_ok is not None and not await budget_ok()):
        return original_content

    error_block = ""
    if previous_errors:
        joined = "\n".join(f"- {e}" for e in previous_errors)
        error_block = (
            f"\nPREVIOUS ATTEMPT FAILED VERIFICATION WITH THESE EXACT ERRORS:\n"
            f"{joined}\n"
            f"You MUST resolve every error above while preserving valid syntax.\n"
        )

    lines = original_content.splitlines(keepends=True)
    total_lines = len(lines)
    use_windowed = total_lines > 120

    if use_windowed:
        win_start = max(1, finding.line_start - 35)
        win_end = min(total_lines, finding.line_end + 35)
        imports_header = "".join(lines[: min(25, total_lines)])
        window_text = "".join(lines[win_start - 1 : win_end])
        user_prompt = (
            f"Finding details:\n"
            f"- File: {finding.file_path} (language: {finding.language}, total lines: {total_lines})\n"
            f"- Flagged Lines: {finding.line_start}-{finding.line_end}\n"
            f"- Target Window Provided: lines {win_start}-{win_end}\n"
            f"- Vulnerable Algorithm: {finding.algorithm}\n"
            f"- Fix Tier: {finding.fix_tier.value}\n"
            f"- Required Quantum-Resistant Target: {finding.recommended_target} ({finding.standard_ref})\n"
            f"- Context: {finding.data_context}\n"
            f"{error_block}\n"
            f"Top of file (imports visibility only — do NOT repeat unless adding to extra_imports):\n"
            f"{wrap_untrusted(imports_header, source=f'{finding.file_path}:head')}\n\n"
            f"Editable window (lines {win_start}-{win_end}):\n"
            f"{wrap_untrusted(window_text, source=f'{finding.file_path}:{win_start}-{win_end}')}\n\n"
            f"Return ONLY a JSON object with keys:\n"
            f"- \"replacement_window\": string replacing ONLY lines {win_start}-{win_end} cleanly (preserving indentation)\n"
            f"- \"extra_imports\": list of import lines to add at top if not already imported (or [])\n"
            f"- \"summary\": 1-sentence explanation"
        )
    else:
        user_prompt = (
            f"Finding details:\n"
            f"- File: {finding.file_path} (language: {finding.language})\n"
            f"- Lines: {finding.line_start}-{finding.line_end}\n"
            f"- Vulnerable Algorithm: {finding.algorithm}\n"
            f"- Fix Tier: {finding.fix_tier.value}\n"
            f"- Required Quantum-Resistant Target: {finding.recommended_target} ({finding.standard_ref})\n"
            f"- Context: {finding.data_context}\n"
            f"{error_block}\n"
            f"Full current file contents:\n"
            f"{wrap_untrusted(original_content, source=finding.file_path)}\n\n"
            f"Return ONLY the JSON object with 'updated_file_content' and 'summary'."
        )

    try:
        llm = router.strong(temperature=0.0)
        response = await llm.ainvoke(
            [
                SystemMessage(content=REMEDIATOR_SYSTEM_PROMPT),
                HumanMessage(content=user_prompt),
            ]
        )
        telemetry.record_response(response, tier="strong", router=router, label=f"remediate:{finding.file_path}")
        raw_text = _content_to_text(response.content)
        parsed = _extract_json_object(raw_text)

        if parsed and use_windowed and isinstance(parsed.get("replacement_window"), str):
            rep_win = parsed["replacement_window"]
            if rep_win.strip():
                rep_lines = rep_win.splitlines(keepends=True)
                if rep_lines and not rep_lines[-1].endswith("\n"):
                    rep_lines[-1] += "\n"
                new_lines = lines[: win_start - 1] + rep_lines + lines[win_end:]
                # Prepend any needed extra imports cleanly after module docstring/existing imports
                extra_imports = parsed.get("extra_imports") or []
                if isinstance(extra_imports, list):
                    existing_text = "".join(new_lines)
                    to_insert = [
                        f"{imp.strip()}\n"
                        for imp in extra_imports
                        if isinstance(imp, str) and imp.strip() and imp.strip() not in existing_text
                    ]
                    if to_insert:
                        insert_at = 0
                        for idx, ln in enumerate(new_lines[:40]):
                            s = ln.strip()
                            if s.startswith(("import ", "from ", "const ", "require(", "#!")):
                                insert_at = idx
                                break
                        new_lines = new_lines[:insert_at] + to_insert + new_lines[insert_at:]
                merged = "".join(new_lines)
                if merged.strip() and merged != original_content:
                    return merged

        if parsed and isinstance(parsed.get("updated_file_content"), str) and parsed["updated_file_content"].strip():
            candidate_text = parsed["updated_file_content"]
            if candidate_text != original_content:
                return candidate_text
    except Exception:
        pass
    return original_content


# =============================================================================
# LangGraph Graph 2 Nodes
# =============================================================================

async def _run_tier2a_config_migrations(
    scan_id: str,
    repo_local_path: str,
    findings: list[Finding],
    *,
    policy: PolicyConfig,
) -> dict[str, Finding]:
    """Tier 2a in isolation: group ready config findings by file, build the change from HEAD bottom-up,
    verify it on its own (syntax, re-scan, sandbox), save it under .git/quantumpatch/ for its own pull
    request, and always restore the workspace file. Not-ready findings stay review diffs with blockers."""
    by_file: dict[str, list[Finding]] = {}
    for f in findings:
        by_file.setdefault(f.file_path, []).append(f)

    method = "codemod (Tier 2a): add X25519MLKEM768 ahead of the classical key-exchange groups"
    out: dict[str, Finding] = {}

    for file_path, group in by_file.items():
        try:
            target_path = safe_resolve_path(repo_local_path, file_path)
            if not target_path.is_file():
                continue
        except ValueError:
            continue

        on_disk = target_path.read_text(encoding="utf-8", errors="replace")
        head_content = _head_content(repo_local_path, file_path, on_disk)

        ready_items = []
        not_ready_items = []
        for f in group:
            a = assess_tier2(
                head_content,
                algorithm=f.algorithm,
                language=f.language,
                line_start=f.line_start,
                line_end=f.line_end,
                file_path=f.file_path,
                data_impact=f.data_impact,
                repo_root=repo_local_path,
                policy=policy,
            )
            if a.ready:
                ready_items.append((f, a))
            else:
                not_ready_items.append((f, a))

        for f, a in not_ready_items:
            preview = hybrid_kex_fix(head_content, language=f.language, line_start=f.line_start, file_path=f.file_path)
            if preview is None:
                continue
            diff = build_unified_diff(f.file_path, head_content, preview)
            missing = "; ".join(f"{p.label}: {p.unlock or p.detail}" for p in a.blockers)
            reason = f"Tier 2a, not applied until its preconditions are met. {missing}"
            await emit_event(
                scan_id=scan_id,
                event_type=TraceEventType.FIX_STATUS,
                stage="remediator",
                message=f"Tier-2a fix for {f.file_path}:{f.line_start} kept for review: {missing}",
                payload={
                    "finding_id": f.id,
                    "file_path": f.file_path,
                    "tier2_class": "config",
                    "auto_applied": False,
                    "blockers": [p.id for p in a.blockers],
                },
            )
            out[f.id] = f.model_copy(
                update={
                    "tier2_class": a.tier2_class,
                    "tier2_reason": a.reason,
                    "tier2_preconditions": [p.to_dict() for p in a.preconditions],
                    "patch_diff": diff,
                    "verification_json": {"skipped": True, "skip_reason": reason, "method": "none"},
                }
            )

        if not ready_items:
            continue

        patched = head_content
        applied_items = []
        for f, a in sorted(ready_items, key=lambda pair: -pair[0].line_start):
            next_text = hybrid_kex_fix(patched, language=f.language, line_start=f.line_start, file_path=f.file_path)
            if next_text is not None and next_text != patched:
                patched = next_text
                applied_items.append((f, a))

        if not applied_items:
            continue

        change_id = tier2a_change_id(file_path)
        per_finding_results: dict[str, dict] = {}
        report = None
        sandbox_errors: list[str] = []

        target_path.write_text(patched, encoding="utf-8")
        try:
            for f, _a in applied_items:
                result = await verify_file(
                    repo_local_path=repo_local_path,
                    file_path=f.file_path,
                    language=f.language,
                    algorithm=f.algorithm,
                )
                syntax_ok = bool(result.get("syntax_ok", False))
                rescan_clean = bool(result.get("rescan_clean", False))
                errors = [str(e) for e in result.get("errors", [])]
                if rescan_clean and f.fingerprint and await asyncio.to_thread(
                    _finding_still_present, repo_local_path, f
                ):
                    rescan_clean = False
                    errors.append(f"re-scan still finds this {f.algorithm} finding at its original code")
                per_finding_results[f.id] = {
                    "syntax_ok": syntax_ok,
                    "rescan_clean": rescan_clean,
                    "errors": errors,
                }

            all_passed = all(r["syntax_ok"] and r["rescan_clean"] for r in per_finding_results.values())
            if all_passed and sandbox_mode() != "off":
                await emit_event(
                    scan_id=scan_id,
                    event_type=TraceEventType.STAGE,
                    stage="verifier",
                    message=f"Sandbox: build, typecheck and tests for Tier-2a change in {file_path} in a "
                            "network-less container...",
                )
                report = await asyncio.to_thread(
                    run_sandbox,
                    repo_local_path,
                    [file_path],
                    timeout_s=int(os.getenv("QP_SANDBOX_TIMEOUT", "300")),
                )
                await emit_event(
                    scan_id=scan_id,
                    event_type=TraceEventType.FIX_STATUS,
                    stage="verifier",
                    tool_name="sandbox",
                    message=f"Sandbox {report.status}: {report.reason}",
                    payload={
                        "status": report.status,
                        "reason": report.reason,
                        "change_id": change_id,
                        "attempt": 1,
                        "checks": [
                            {"check": c.check, "status": c.status, "exit_code": c.exit_code}
                            for c in report.checks
                        ],
                    },
                )
                if report.status == "failed":
                    all_passed = False
                    sandbox_errors = [
                        f"Sandbox {r.check} fails after the patch (it passes on the original code):\n"
                        f"{r.output[-1500:]}"
                        for r in report.regressions
                    ]
        finally:
            target_path.write_text(on_disk, encoding="utf-8")

        diff = build_unified_diff(file_path, head_content, patched)
        if all_passed:
            seen_pre: set[str] = set()
            preconditions: list[dict[str, str]] = []
            for _f, a in applied_items:
                for p in a.preconditions:
                    if p.id not in seen_pre:
                        seen_pre.add(p.id)
                        preconditions.append(p.to_dict())
            saved = {
                "kind": "2a",
                "change_id": change_id,
                "file_path": file_path,
                "files": {file_path: patched},
                "finding_ids": [f.id for f, _ in applied_items],
                "lines": sorted(f.line_start for f, _ in applied_items),
                "preconditions": preconditions,
                "verification": {"syntax_ok": True, "rescan_clean": True, "attempts": 1},
                "sandbox": report.to_dict() if report else {},
            }
            await asyncio.to_thread(save_change, repo_local_path, change_id, saved)
            for f, a in applied_items:
                ver_dict = {
                    "syntax_ok": True,
                    "rescan_clean": True,
                    "attempts": 1,
                    "errors": [],
                    "method": method,
                    "tier2_auto": True,
                    "change_id": change_id,
                }
                if report is not None:
                    ver_dict["sandbox"] = report.status
                    ver_dict["sandbox_reason"] = report.reason
                await emit_event(
                    scan_id=scan_id,
                    event_type=TraceEventType.FIX_STATUS,
                    stage="remediator",
                    message=(
                        f"Tier-2a fix for {f.file_path}:{f.line_start} verified in isolation "
                        "and ready for its own pull request"
                    ),
                    payload={
                        "finding_id": f.id,
                        "file_path": f.file_path,
                        "tier2_class": "config",
                        "auto_applied": True,
                        "change_id": change_id,
                        "method": method,
                    },
                )
                out[f.id] = f.model_copy(
                    update={
                        "tier2_class": a.tier2_class,
                        "tier2_reason": a.reason,
                        "tier2_preconditions": [p.to_dict() for p in a.preconditions],
                        "patch_diff": diff,
                        "verification_json": ver_dict,
                    }
                )
        else:
            await asyncio.to_thread(remove_saved_change, repo_local_path, change_id)
            for f, a in applied_items:
                res = per_finding_results[f.id]
                errors = [*res["errors"], *sandbox_errors]
                ver_dict = {
                    "syntax_ok": res["syntax_ok"],
                    "rescan_clean": res["rescan_clean"],
                    "attempts": 1,
                    "errors": errors,
                    "reverted": True,
                    "method": method,
                }
                if report is not None:
                    ver_dict["sandbox"] = report.status
                    ver_dict["sandbox_reason"] = report.reason
                    if report.status == "failed":
                        ver_dict["sandbox_ok"] = False
                await emit_event(
                    scan_id=scan_id,
                    event_type=TraceEventType.FIX_STATUS,
                    stage="verifier",
                    tool_name="py_compile / node --check",
                    message=(
                        f"Verify {f.file_path} [{f.algorithm}] (Tier 2a): "
                        f"FAILED ({'; '.join(errors)[:120]}) — reverted"
                    ),
                    payload={
                        "finding_id": f.id,
                        "file_path": f.file_path,
                        "status": "failed",
                        "reverted": True,
                        "syntax_ok": res["syntax_ok"],
                        "rescan_clean": res["rescan_clean"],
                        "errors": errors,
                    },
                )
                out[f.id] = f.model_copy(
                    update={
                        "tier2_class": a.tier2_class,
                        "tier2_reason": a.reason,
                        "tier2_preconditions": [p.to_dict() for p in a.preconditions],
                        "patch_diff": diff,
                        "verification_json": ver_dict,
                    }
                )

    return out


MAX_FIXES_PER_RUN = 500


async def remediator_node(state: FixGraphState) -> FixGraphState:
    scan_id = state["scan_id"]
    repo_local_path = state["repo_local_path"]
    retry_count = int(state.get("retry_count", 0))
    retry_errors = dict(state.get("retry_errors", {}))
    original_files = dict(state.get("original_files", {}))
    findings = [Finding(**f) for f in state.get("findings", [])]
    access = await llm_for_scan(scan_id)
    router = access.router
    telemetry = CostTelemetry()
    no_ai_hint = "" if access.is_configured else f". No AI patch: {access.reason}; fix it by hand"
    policy = await asyncio.to_thread(_repo_policy, repo_local_path)

    await update_scan(scan_id, status=ScanStatus.FIXING)
    attempt_num = retry_count + 1
    await emit_event(
        scan_id=scan_id,
        event_type=TraceEventType.STAGE,
        stage="remediator",
        message=(
            f"Remediator attempt #{attempt_num}: applying Tier-1 auto-fixes and generating Tier-2 review diffs..."
            if retry_count == 0
            else f"Self-healing retry #{retry_count}: feeding exact verifier errors back to {router.config.strong_model}..."
        ),
        payload={"attempt": attempt_num, "retrying_ids": list(retry_errors.keys())},
    )

    # Tier 2b first, on the clean workspace (its sandbox compares against the original code): an agent migrates
    # each signature protocol this repository signs and verifies itself. See app/graphs/tier2_agent.py.
    aside = await asyncio.to_thread(_set_aside, repo_local_path) if retry_count == 0 else {}
    in_repo_done: dict[str, Finding] = {}
    in_repo = [f for f in findings if f.tier2_class == "in_repo" and not f.is_false_positive]
    if in_repo and retry_count == 0:
        in_repo_done = await run_in_repo_migrations(
            scan_id, repo_local_path, in_repo, router=router, ai_configured=access.is_configured,
            ai_reason=access.reason, telemetry=telemetry, policy=policy,
            budget_ok=lambda: access.check(telemetry, "fix", scan_id))

    # Tier 2a next, also on the clean workspace: each ready config change is verified in isolation,
    # saved for its own pull request, and the file is restored so Tier-1 edits never mix into it.
    config_done: dict[str, Finding] = {}
    config_findings = [
        f for f in findings
        if f.tier2_class == "config" and not f.is_false_positive and f.id not in in_repo_done
    ]
    if config_findings and retry_count == 0:
        config_done = await _run_tier2a_config_migrations(
            scan_id, repo_local_path, config_findings, policy=policy
        )

    if aside:
        await asyncio.to_thread(_restore, repo_local_path, aside)

    # Group findings by file_path: run different files in parallel (Sem=3),
    # while running findings inside the same file sequentially to avoid clobbering edits.
    by_file: dict[str, list[Finding]] = {}
    started = 0
    passthrough: list[Finding] = [*in_repo_done.values(), *config_done.values()]
    for f in findings:
        if f.id in in_repo_done or f.id in config_done:
            continue
        if f.is_false_positive or (retry_count > 0 and (f.fix_tier != FixTier.TIER_1_AUTO or f.id not in retry_errors)):
            passthrough.append(f)
            continue
        if f.fix_tier == FixTier.TIER_1_AUTO and retry_count == 0:
            started += 1
            if started > MAX_FIXES_PER_RUN:
                passthrough.append(f.model_copy(update={"verification_json": {
                    "skipped": True, "method": "none",
                    "skip_reason": f"One run fixes at most {MAX_FIXES_PER_RUN} findings. Merge these fixes, then scan again.",
                }}))
                continue
        by_file.setdefault(f.file_path, []).append(f)

    sem = asyncio.Semaphore(3)
    file_lock = asyncio.Lock()

    async def _process_file_group(file_path: str, group: list[Finding]) -> list[Finding]:
        results: list[Finding] = []
        async with sem:
            try:
                target_path = safe_resolve_path(repo_local_path, file_path)
                if not target_path.is_file():
                    return group
            except ValueError:
                return group

            async with file_lock:
                if file_path not in original_files:
                    on_disk = target_path.read_text(encoding="utf-8", errors="replace")
                    original_files[file_path] = _head_content(repo_local_path, file_path, on_disk)

            for f in group:
                if f.fix_tier != FixTier.TIER_1_AUTO and f.patch_diff and retry_count == 0:
                    await emit_event(
                        scan_id=scan_id,
                        event_type=TraceEventType.FIX_STATUS,
                        stage="remediator",
                        message=f"Retained Tier-2 review diff for {f.file_path} ({f.algorithm} -> {f.recommended_target}; not auto-applied)",
                        payload={"finding_id": f.id, "file_path": f.file_path, "fix_tier": f.fix_tier.value, "auto_applied": False},
                    )
                    results.append(f)
                    continue

                current_on_disk = target_path.read_text(encoding="utf-8", errors="replace")
                base_content = original_files[file_path] if (retry_count > 0 and len(group) == 1) else current_on_disk
                prev_errs = retry_errors.get(f.id, [])

                if f.fix_tier == FixTier.TIER_1_AUTO:
                    await emit_event(
                        scan_id=scan_id,
                        event_type=TraceEventType.FIX_STATUS,
                        stage="remediator",
                        message=f"Generating Tier-1 patch for {f.file_path}:{f.line_start} ({f.algorithm})...",
                        payload={"finding_id": f.id, "file_path": f.file_path, "status": "patching", "attempt": attempt_num},
                    )

                if f.fix_tier == FixTier.TIER_1_AUTO:
                    # Codemod first (not on a retry: a retry fixes a patch that failed verification).
                    codemod = None if prev_errs else await asyncio.to_thread(
                        codemod_fix, base_content, algorithm=f.algorithm, language=f.language, line_start=f.line_start,
                        line_end=f.line_end, file_path=f.file_path, fingerprint=f.fingerprint,
                        repo_root=repo_local_path,
                    )
                    if codemod is not None and codemod.applied:
                        new_content, method = codemod.content, f"codemod: {codemod.summary}"
                    elif codemod is not None and codemod.migration_plan:
                        # Existing data depends on the algorithm: a swap by an AI would break it just the same
                        new_content, method = base_content, "none"
                    else:
                        new_content = await _generate_remediated_content(
                            finding=f,
                            original_content=base_content,
                            previous_errors=prev_errs,
                            router=router,
                            telemetry=telemetry,
                            budget_ok=lambda: access.check(telemetry, "fix", scan_id),
                        )
                        method = f"AI patch ({router.config.strong_model})"
                        problem = await asyncio.to_thread(ai_patch_problem, repo_local_path, f, base_content, new_content)
                        if problem:
                            await emit_event(
                                scan_id=scan_id, event_type=TraceEventType.FIX_STATUS, stage="remediator",
                                message=f"Refused the AI's patch for {f.file_path}:{f.line_start}: {problem}",
                                payload={"finding_id": f.id, "file_path": f.file_path, "refused": True},
                            )
                            new_content = base_content
                    if new_content == base_content and retry_count == 0:
                        reason = codemod.reason if codemod is not None else "no patch"
                        reason += no_ai_hint
                        await emit_event(
                            scan_id=scan_id,
                            event_type=TraceEventType.FIX_STATUS,
                            stage="remediator",
                            message=f"No safe automatic fix for {f.file_path}:{f.line_start} ({f.algorithm}): {reason}",
                            payload={"finding_id": f.id, "file_path": f.file_path, "skipped": True, "reason": reason},
                        )
                        results.append(f.model_copy(update={
                            "verification_json": {"skipped": True, "skip_reason": reason, "method": "none"},
                        }))
                        continue
                    # Always anchor Tier-1 diff to git HEAD (original_files[file_path]) so it matches verify_file_sync
                    diff_text = build_unified_diff(f.file_path, original_files[file_path], new_content)
                    if not diff_text:
                        diff_text = build_unified_diff(f.file_path, base_content, new_content) or f.patch_diff
                    if new_content != base_content:
                        target_path.write_text(new_content, encoding="utf-8")
                    await emit_event(
                        scan_id=scan_id,
                        event_type=TraceEventType.FIX_STATUS,
                        stage="remediator",
                        message=f"Applied Tier-1 patch to {f.file_path} ({f.algorithm} -> {f.recommended_target}) by {method}",
                        payload={"finding_id": f.id, "file_path": f.file_path, "fix_tier": f.fix_tier.value,
                                 "attempt": attempt_num, "method": method},
                    )
                    results.append(f.model_copy(update={"patch_diff": diff_text, "verification_json": {"method": method}}))
                elif f.data_impact in {"stored", "external"} and not router.is_configured:
                    # Tier 2c without an LLM: nothing to draft. Record why it isn't fixed (the migration plan
                    # is on the finding itself).
                    reason = (f"Tier-2c: existing data depends on {f.algorithm} here ({f.data_impact_reason}); "
                              "migrate with the plan instead of swapping" + (
                                  "" if access.is_configured else f". No AI draft: {access.reason}"))
                    await emit_event(
                        scan_id=scan_id,
                        event_type=TraceEventType.FIX_STATUS,
                        stage="remediator",
                        message=f"No automatic fix for {f.file_path}:{f.line_start} ({f.algorithm}): {reason}",
                        payload={"finding_id": f.id, "file_path": f.file_path, "skipped": True, "reason": reason},
                    )
                    results.append(f.model_copy(update={
                        "verification_json": {"skipped": True, "skip_reason": reason, "method": "none"},
                    }))
                else:
                    new_content = await _generate_remediated_content(
                        finding=f,
                        original_content=base_content,
                        previous_errors=prev_errs,
                        router=router,
                        telemetry=telemetry,
                        budget_ok=lambda: access.check(telemetry, "fix", scan_id),
                    )
                    diff_text = (
                        build_unified_diff(f.file_path, original_files[file_path], new_content)
                        if new_content != original_files[file_path]
                        else (f.patch_diff or _deterministic_preview_patch(repo_local_path, f))
                    )
                    await emit_event(
                        scan_id=scan_id,
                        event_type=TraceEventType.FIX_STATUS,
                        stage="remediator",
                        message=f"Generated Tier-2 review diff for {f.file_path} ({f.algorithm} -> {f.recommended_target}; not auto-applied)",
                        payload={"finding_id": f.id, "file_path": f.file_path, "fix_tier": f.fix_tier.value, "auto_applied": False},
                    )
                    results.append(f.model_copy(update={"patch_diff": diff_text}))
        return results

    try:
        grouped_results = await asyncio.gather(*(_process_file_group(fp, grp) for fp, grp in by_file.items()))
    finally:   # what the AI cost counts towards the budget even when something else fails
        await access.record(telemetry, "fix", scan_id)
    by_id: dict[str, Finding] = {f.id: f for f in passthrough}
    for grp in grouped_results:
        for f in grp:
            by_id[f.id] = f
    updated_findings = [by_id[f.id] for f in findings]

    return {
        "findings": [f.model_dump() for f in updated_findings],
        "original_files": original_files,
        "cost_usd": round(float(state.get("cost_usd", 0.0)) + telemetry.total_cost_usd, 6),
    }


async def verifier_node(state: FixGraphState) -> FixGraphState:
    scan_id = state["scan_id"]
    repo_local_path = state["repo_local_path"]
    retry_count = int(state.get("retry_count", 0))
    attempt_num = retry_count + 1
    findings = [Finding(**f) for f in state.get("findings", [])]

    await emit_event(
        scan_id=scan_id,
        event_type=TraceEventType.STAGE,
        stage="verifier",
        message=f"Running syntax check (py_compile / node --check) + crypto re-scan (attempt #{attempt_num})...",
    )

    new_retry_errors: dict[str, list[str]] = {}
    verified_findings: list[Finding] = []
    all_syntax_ok = True
    all_rescan_clean = True

    for f in findings:
        prior = f.verification_json if isinstance(f.verification_json, dict) else f.verification_json.model_dump()
        if f.is_false_positive or f.fix_tier != FixTier.TIER_1_AUTO or prior.get("skipped"):
            verified_findings.append(f)
            continue

        result = await verify_file(
            repo_local_path=repo_local_path,
            file_path=f.file_path,
            language=f.language,
            algorithm=f.algorithm,
        )
        syntax_ok = bool(result.get("syntax_ok", False))
        rescan_clean = bool(result.get("rescan_clean", False))
        errors = [str(e) for e in result.get("errors", [])]
        # The file-level re-scan only counts hits; this finding itself must be gone too.
        if rescan_clean and f.fingerprint and await asyncio.to_thread(
            _finding_still_present, repo_local_path, f
        ):
            rescan_clean = False
            errors.append(f"re-scan still finds this {f.algorithm} finding at its original code")
        passed = syntax_ok and rescan_clean
        will_retry = (not passed) and ((retry_count + 1) < int(state.get("max_retries", 2)))
        status_str = "verified" if passed else ("retry" if will_retry else "failed")
        self_healed = passed and attempt_num > 1

        ver = VerificationResult(
            syntax_ok=syntax_ok,
            rescan_clean=rescan_clean,
            attempts=attempt_num,
            errors=errors,
        )
        ver_dict = ver.model_dump()
        if prior.get("method"):
            ver_dict["method"] = prior["method"]
        if self_healed:
            ver_dict["self_healed"] = True

        if not syntax_ok:
            all_syntax_ok = False
        if not rescan_clean:
            all_rescan_clean = False
        if not passed:
            new_retry_errors[f.id] = errors or ["Verification failed"]

        status_icon = "PASS (Syntax OK + Re-Scan Clean)" if passed else f"FAILED ({'; '.join(errors)[:120]})"
        await emit_event(
            scan_id=scan_id,
            event_type=TraceEventType.FIX_STATUS,
            stage="verifier",
            tool_name="py_compile / node --check",
            message=f"Verify {f.file_path} [{f.algorithm}]: {status_icon}",
            payload={
                "finding_id": f.id,
                "file_path": f.file_path,
                "status": status_str,
                "syntax_ok": syntax_ok,
                "rescan_clean": rescan_clean,
                "self_healed": self_healed,
                "attempt": attempt_num,
                "errors": errors,
            },
        )
        verified_findings.append(f.model_copy(update={"verification_json": ver_dict}))

    verified_findings = await _sandbox_check(scan_id, repo_local_path, verified_findings, new_retry_errors,
                                             attempt_num)
    return {
        "findings": [f.model_dump() for f in verified_findings],
        "retry_errors": new_retry_errors,
        "retry_count": retry_count + 1,
        "syntax_ok": all_syntax_ok,
        "rescan_clean": all_rescan_clean,
    }


def sandbox_mode() -> str:
    """QP_SANDBOX: "auto" (default: run when a Docker daemon is reachable) or "off"."""
    return "off" if os.getenv("QP_SANDBOX", "auto").strip().lower() in {"off", "0", "false", "no"} else "auto"


async def _sandbox_check(scan_id: str, repo_local_path: str, findings: list[Finding],
                         retry_errors: dict[str, list[str]], attempt_num: int) -> list[Finding]:
    """Build / typecheck / test the patched tree in the network-less sandbox (engine sandbox.py) once per
    verification round. A check the patch breaks (it passes on the original code) fails the findings whose
    files the errors name, or all of this round's patches when none is named; they go to the retry with the
    tool's output, then are reverted. Unavailable or inconclusive results never fail a patch."""
    patched = [f for f in findings if f.fix_tier == FixTier.TIER_1_AUTO and not f.is_false_positive
               and f.id not in retry_errors and isinstance(f.verification_json, dict)
               and f.verification_json.get("syntax_ok") and f.verification_json.get("rescan_clean")]
    if not patched or sandbox_mode() == "off":
        return findings
    changed = sorted({f.file_path for f in patched})
    await emit_event(scan_id=scan_id, event_type=TraceEventType.STAGE, stage="verifier",
                     message=f"Sandbox: build, typecheck and tests for {len(changed)} patched file(s) in a "
                             "network-less container...")
    report = await asyncio.to_thread(run_sandbox, repo_local_path, changed,
                                     timeout_s=int(os.getenv("QP_SANDBOX_TIMEOUT", "300")))
    await emit_event(scan_id=scan_id, event_type=TraceEventType.FIX_STATUS, stage="verifier", tool_name="sandbox",
                     message=f"Sandbox {report.status}: {report.reason}",
                     payload={"status": report.status, "reason": report.reason, "attempt": attempt_num,
                              "checks": [{"check": c.check, "status": c.status, "exit_code": c.exit_code}
                                         for c in report.checks]})
    blamed: set[str] = set()
    if report.status == "failed":
        named = {f.id for f in patched if any(f.file_path in r.output for r in report.regressions)}
        blamed = named or {f.id for f in patched}
    out: list[Finding] = []
    for f in findings:
        if f not in patched:
            out.append(f)
            continue
        ver = dict(f.verification_json)
        ver["sandbox"] = report.status
        ver["sandbox_reason"] = report.reason
        if f.id in blamed:
            errors = [f"Sandbox {r.check} fails after the patch (it passes on the original code):\n"
                      f"{r.output[-1500:]}" for r in report.regressions]
            ver["errors"] = [*ver.get("errors", []), *errors]
            ver["sandbox_ok"] = False
            retry_errors[f.id] = errors
        out.append(f.model_copy(update={"verification_json": ver}))
    return out


def _ver(f: Finding) -> dict:
    return f.verification_json if isinstance(f.verification_json, dict) else f.verification_json.model_dump()


def _repo_policy(repo_local_path: str) -> PolicyConfig:
    """The repository's quantumpatch.yaml (it decides whether Tier-2 fixes may be applied); defaults if unreadable."""
    try:
        return load_policy(repo_local_path)
    except (OSError, ValueError):
        return PolicyConfig()


def _finding_still_present(repo_local_path: str, finding: Finding) -> bool:
    try:
        text = safe_resolve_path(repo_local_path, finding.file_path).read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return False
    return any(c.fingerprint == finding.fingerprint for c in scan_text(finding.file_path, text, finding.language))


def should_retry(state: FixGraphState) -> str:
    """Conditional router: Pass -> rescore_node; Failed & retry_count < max_retries -> remediator_node."""
    retry_errors = state.get("retry_errors", {})
    retry_count = int(state.get("retry_count", 0))
    max_retries = int(state.get("max_retries", 2))
    if retry_errors and retry_count < max_retries:
        return "retry"
    return "rescore"


async def _rebuild_file(repo_root: str, rel: str, original: str, verified: list[Finding]) -> dict[str, str]:
    """Write `original` and apply the verified rule-based fixes again, each checked. Returns their diffs by finding."""
    target = safe_resolve_path(repo_root, rel)
    text, kept = original, {}
    for f in verified:
        if not str(_ver(f).get("method", "")).startswith("codemod"):
            continue
        fix = await asyncio.to_thread(codemod_fix, text, algorithm=f.algorithm, language=f.language,
                                      line_start=f.line_start, line_end=f.line_end, file_path=rel,
                                      fingerprint=f.fingerprint, repo_root=repo_root)
        if fix.applied:
            text = fix.content
            kept[f.id] = build_unified_diff(rel, original, text)
    target.write_text(text, encoding="utf-8")
    for f in [f for f in verified if f.id in kept]:
        result = await verify_file(repo_local_path=repo_root, file_path=rel, language=f.language, algorithm=f.algorithm)
        if not result.get("syntax_ok") or await asyncio.to_thread(_finding_still_present, repo_root, f):
            target.write_text(original, encoding="utf-8")
            return {}
    return kept


async def rescore_node(state: FixGraphState) -> FixGraphState:
    scan_id = state["scan_id"]
    repo_local_path = state["repo_local_path"]
    retry_errors = state.get("retry_errors", {})
    original_files = state.get("original_files", {})
    findings = [Finding(**f) for f in state.get("findings", [])]

    # A file with a patch that never passed goes back to its original content, and only the verified rule-based fixes
    # are made again. Leaving the file as it is would put the failed patch into the pull request along with them.
    failed_files = {f.file_path for f in findings if f.id in retry_errors and f.fix_tier == FixTier.TIER_1_AUTO}
    kept: dict[str, str] = {}   # finding id -> its diff, for fixes that survived
    for rel in sorted(failed_files & original_files.keys()):
        verified = [f for f in findings if f.file_path == rel and f.id not in retry_errors and is_finding_verified_fixed(f)]
        kept |= await _rebuild_file(repo_local_path, rel, original_files[rel], verified)
        await emit_event(
            scan_id=scan_id,
            event_type=TraceEventType.FIX_STATUS,
            stage="rescore",
            message=f"Reverted unverified patch on {rel} to preserve repository syntax integrity",
            payload={"file_path": rel, "status": "failed", "reverted": True},
        )
    final_findings: list[Finding] = []
    for f in findings:
        if f.file_path in failed_files and f.id not in kept and f.fix_tier == FixTier.TIER_1_AUTO \
                and not f.is_false_positive and not _ver(f).get("skipped"):
            final_findings.append(f.model_copy(update={"verification_json": {**_ver(f), "reverted": True}}))
        else:
            final_findings.append(f.model_copy(update={"patch_diff": kept[f.id]}) if f.id in kept else f)

    before_score = float(state.get("before_score", 0.0))
    after_score = compute_readiness_score(final_findings, exclude_verified_fixes=True)
    fixed_count = sum(1 for f in final_findings if not f.is_false_positive and is_finding_verified_fixed(f))
    tier1_total = sum(1 for f in final_findings if not f.is_false_positive and f.fix_tier == FixTier.TIER_1_AUTO)
    auto_total = sum(
        1 for f in final_findings
        if not f.is_false_positive and (f.fix_tier == FixTier.TIER_1_AUTO or _ver(f).get("tier2_auto"))
    )
    syntax_ok = bool(state.get("syntax_ok", True)) if tier1_total > 0 else True
    rescan_clean = bool(state.get("rescan_clean", True)) if tier1_total > 0 else True

    # Refresh CBOM + cost metrics
    scan_detail = await get_scan(scan_id, include_findings=True)
    repo_url = scan_detail.repo_url if scan_detail else ""
    cbom_json = generate_cbom(scan_id=scan_id, repo_url=repo_url, findings=final_findings)
    metrics_dict = (
        scan_detail.metrics_json.model_dump()
        if scan_detail and hasattr(scan_detail.metrics_json, "model_dump")
        else dict(scan_detail.metrics_json if scan_detail else {})
    )
    metrics_dict["total_cost_usd"] = round(
        float(metrics_dict.get("total_cost_usd", 0.0)) + float(state.get("cost_usd", 0.0)),
        6,
    )

    await save_findings(scan_id, final_findings)
    await update_scan(
        scan_id,
        status=ScanStatus.DONE,
        after_score=after_score,
        cbom_json=cbom_json,
        metrics_json=metrics_dict,
    )

    await emit_event(
        scan_id=scan_id,
        event_type=TraceEventType.FIX_STATUS,
        stage="rescore",
        message=(
            f"Auto-Fix complete — {fixed_count}/{auto_total} verified | "
            f"Readiness Score: {before_score} -> {after_score}"
        ),
        payload={
            "before_score": before_score,
            "after_score": after_score,
            "fixed_count": fixed_count,
            "syntax_ok": syntax_ok,
            "rescan_clean": rescan_clean,
        },
    )
    await emit_event(
        scan_id=scan_id,
        event_type=TraceEventType.SCAN_COMPLETE,
        stage="rescore",
        message=f"Remediation verified and rescored ({before_score} -> {after_score})",
        payload={
            "before_score": before_score,
            "after_score": after_score,
            "fixed_count": fixed_count,
            "syntax_ok": syntax_ok,
            "rescan_clean": rescan_clean,
        },
    )

    return {
        "findings": [f.model_dump() for f in final_findings],
        "after_score": after_score,
        "fixed_count": fixed_count,
        "syntax_ok": syntax_ok,
        "rescan_clean": rescan_clean,
    }


def build_fix_graph():
    """Compile LangGraph Graph 2 (Remediate & Self-Verify)."""
    builder = StateGraph(FixGraphState)
    builder.add_node("remediator_node", remediator_node)
    builder.add_node("verifier_node", verifier_node)
    builder.add_node("rescore_node", rescore_node)

    builder.add_edge(START, "remediator_node")
    builder.add_edge("remediator_node", "verifier_node")
    builder.add_conditional_edges(
        "verifier_node",
        should_retry,
        {
            "retry": "remediator_node",
            "rescore": "rescore_node",
        },
    )
    builder.add_edge("rescore_node", END)
    return builder.compile()


fix_graph = build_fix_graph()


async def run_fix_pipeline(scan_id: str) -> FixGraphState:
    """Execute Graph 2 on an existing completed scan."""
    scan = await get_scan(scan_id, include_findings=True)
    if not scan:
        raise KeyError(f"Scan not found: {scan_id}")
    if not scan.repo_local_path:
        raise ValueError("Scan repository local path is missing; re-run scan before auto-fix.")
    if scan.before_score is None and not scan.findings:
        raise ValueError("The scan did not finish; scan again before auto-fix.")

    initial_state: FixGraphState = {
        "scan_id": scan_id,
        "repo_local_path": scan.repo_local_path,
        "compliance_profile": scan.compliance_profile,
        "data_shelf_life_years": scan.data_shelf_life_years,
        "findings": [f.model_dump() for f in scan.findings],
        "original_files": {},
        "retry_errors": {},
        "retry_count": 0,
        "max_retries": 2,
        "before_score": float(scan.before_score or compute_readiness_score(scan.findings, exclude_verified_fixes=False)),
        "cost_usd": 0.0,
    }
    before = await asyncio.to_thread(_leftover_changes, scan.repo_local_path, scan.findings)
    try:
        from app.graphs.llm_waits import show_waits

        with show_waits(scan_id, "remediator"), shared_caller_index():
            return await fix_graph.ainvoke(initial_state)
    except BaseException as exc:
        # Also when the job is cancelled or runs out of time: half-applied patches must not reach a pull request
        await asyncio.to_thread(_restore, scan.repo_local_path, before)
        if not isinstance(exc, Exception):
            raise
        err_msg = f"{type(exc).__name__}: {exc}"
        await update_scan(scan_id, status=ScanStatus.ERROR, error_message=err_msg)
        await emit_event(
            scan_id=scan_id,
            event_type=TraceEventType.ERROR,
            stage="remediator",
            message=f"Auto-fix pipeline failed: {err_msg}",
            payload={"error": err_msg},
        )
        raise


def _new_packages(original: str, patched: str, language: str, repo_root: str) -> list[str]:
    """Third-party packages a patch starts to import that the project doesn't declare."""
    if language == "python":
        found = [set(re.findall(r"(?m)^[ \t]*(?:import|from)[ \t]+([A-Za-z_]\w*)", t)) for t in (original, patched)]
        names, manifests = found[1] - found[0] - set(sys.stdlib_module_names), \
            ("requirements.txt", "pyproject.toml", "Pipfile", "setup.py", "setup.cfg")
        names = {n for n in names if not (Path(repo_root) / n).is_dir() and not (Path(repo_root) / f"{n}.py").is_file()}
    elif language in ("javascript", "typescript"):
        found = [set(re.findall(r"""(?:\bfrom|\brequire\(|\bimport\(?)\s{0,5}['"]([^'".][^'"\n]{0,200})['"]""", t))
                 for t in (original, patched)]
        names = {n for n in found[1] - found[0] if not n.startswith("node:") and n not in _NODE_BUILTINS}
        manifests = ("package.json",)
    else:
        return []
    declared = ""
    for name in manifests:
        try:
            declared += (Path(repo_root) / name).read_text(encoding="utf-8", errors="replace")[:1_000_000].lower()
        except OSError:
            continue
    return sorted(n for n in names if n.lower() not in declared and n.lower().replace("_", "-") not in declared)


_NODE_BUILTINS = {"assert", "buffer", "crypto", "events", "fs", "http", "https", "net", "os", "path", "stream", "tls",
                  "url", "util", "zlib"}


def ai_patch_problem(repo_root: str, finding: Finding, original: str, patched: str) -> str:
    """Why an AI-written patch isn't acceptable ("" when it is). The model has read the scanned code, which may hold
    instructions meant for it, so its answer only gets to change what the finding is about."""
    if patched == original:
        return ""
    problem = patch_scope_problem(original, patched, finding.line_start, finding.line_end)
    if problem:
        return problem
    packages = _new_packages(original, patched, finding.language, repo_root)
    if packages:
        return f"it imports {', '.join(packages)}, which the project doesn't use"
    added = patch_adds_weak_crypto(finding.file_path, original, patched, finding.language)
    return f"it adds {added}" if added else ""


def _leftover_changes(repo_root: str, findings: list[Finding]) -> dict[str, str]:
    """The files as they are now, for `_restore`, after putting back what an interrupted run left behind: a changed
    file without a single verified fix."""
    fixed = {f.file_path for f in findings if is_finding_verified_fixed(f) or _ver(f).get("tier2_auto")}
    # A patch someone rejected afterwards (by suppressing its finding) goes, with its file: the others are redone
    fixed -= {f.file_path for f in findings if f.is_false_positive and f.patch_diff and is_finding_verified_fixed(f)}
    before: dict[str, str] = {}
    for rel in changed_files(repo_root):
        if rel in fixed:
            before[rel] = safe_resolve_path(repo_root, rel).read_text(encoding="utf-8", errors="replace")
        else:
            revert_file(repo_root, rel)
    return before


def _set_aside(repo_root: str) -> dict[str, str]:
    """Put files that an earlier run fixed back to the original code. Returns them, for `_restore`."""
    fixed = {rel: safe_resolve_path(repo_root, rel).read_text(encoding="utf-8", errors="replace")
             for rel in changed_files(repo_root)}
    for rel in fixed:
        revert_file(repo_root, rel)
    return fixed


def _restore(repo_root: str, before: dict[str, str]) -> None:
    for rel in changed_files(repo_root):
        if rel not in before:
            revert_file(repo_root, rel)
    for rel, content in before.items():   # also those that are back at the original code by now
        safe_resolve_path(repo_root, rel).write_text(content, encoding="utf-8")


async def refine_finding_patch(
    scan_id: str,
    finding: Finding,
    repo_local_path: str,
    instruction: str,
) -> Finding:
    """Stretch endpoint helper: refine a single finding's unified diff from user instruction."""
    target_path = safe_resolve_path(repo_local_path, finding.file_path)
    if not target_path.is_file():
        raise FileNotFoundError(f"File not found in repo: {finding.file_path}")
    orig_content = target_path.read_text(encoding="utf-8", errors="replace")

    access = await llm_for_scan(finding.scan_id)
    router = access.router
    telemetry = CostTelemetry()
    if not access.is_configured:
        raise RuntimeError(f"No AI available for refinement: {access.reason}.")

    prompt = (
        f"Finding: {finding.algorithm} in {finding.file_path}:{finding.line_start}-{finding.line_end}\n"
        f"Recommended Target: {finding.recommended_target} ({finding.standard_ref})\n"
        f"User Refinement Instruction: {instruction}\n\n"
        f"Current Patch Diff:\n{finding.patch_diff}\n\n"
        f"Full File:\n{wrap_untrusted(orig_content, source=finding.file_path)}\n\n"
        f"Return ONLY JSON with 'updated_file_content' and 'summary'."
    )
    resp = await router.strong(temperature=0.0).ainvoke(
        [SystemMessage(content=REFINE_SYSTEM_PROMPT), HumanMessage(content=prompt)]
    )
    telemetry.record_response(resp, tier="strong", router=router, label=f"refine:{finding.id}")
    await access.record(telemetry, "refine", finding.scan_id)
    parsed = _extract_json_object(_content_to_text(resp.content))
    if not parsed or not isinstance(parsed.get("updated_file_content"), str):
        raise RuntimeError("LLM did not return a valid refined file payload.")

    new_content = parsed["updated_file_content"]
    problem = await asyncio.to_thread(ai_patch_problem, repo_local_path, finding, orig_content, new_content)
    if problem:
        raise RuntimeError(f"The AI's answer was refused: {problem}.")
    head_baseline = _head_content(repo_local_path, finding.file_path, orig_content)
    new_diff = build_unified_diff(finding.file_path, head_baseline, new_content)
    updated = finding.model_copy(update={"patch_diff": new_diff})

    # If Tier-1, apply & re-verify
    if finding.fix_tier == FixTier.TIER_1_AUTO:
        target_path.write_text(new_content, encoding="utf-8")
        ver = await verify_file(repo_local_path, finding.file_path, finding.language, finding.algorithm)
        if not (ver.get("syntax_ok") and ver.get("rescan_clean")):   # nothing unverified stays on disk
            target_path.write_text(orig_content, encoding="utf-8")
        updated = updated.model_copy(update={"verification_json": ver})

    await save_findings(scan_id, [updated])
    return updated
