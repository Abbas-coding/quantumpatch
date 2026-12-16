"""GitHub PR bot: opens a real PR with verified Tier-1 fixes + CBOM + migration plan.

    resp = await open_pr(scan_id, GitHubPRRequest(title=None, include_tier_1_patches=True))
    # -> GitHubPRResponse(scan_id, pr_url, branch_name, title); scans.pr_url is updated.

Flow (GitHub REST API via httpx, token = GITHUB_BOT_TOKEN, `repo` scope):
  1. resolve target repo; if the bot cannot push to it, fork it into the bot account first
  2. branch `quantumpatch/pqc-<scan_id>` off the default branch
  3. ONE commit via the Git Data API (tree with inline contents): files changed in the clone
     (verified Tier-1 patches) + .quantumpatch/cbom.json + .quantumpatch/MIGRATION_PLAN.md
  4. open the pull request; body summarises scores, applied fixes and Tier-2 review items
Errors raise GitHubPRError(detail, code, status_code) -> map to HTTPException in main.py.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from pathlib import Path

import httpx

from app.cbom import build_cbom
from app.scanner.clone import parse_github_url, safe_path
from app.schemas import Finding, GitHubPRRequest, GitHubPRResponse, ScanDetail
from app.verifier import changed_files

API = "https://api.github.com"


class GitHubPRError(Exception):
    def __init__(self, detail: str, code: str, status_code: int = 502) -> None:
        super().__init__(detail)
        self.detail = detail
        self.code = code
        self.status_code = status_code


def _token() -> str:
    token = os.getenv("GITHUB_BOT_TOKEN", "").strip()
    if not token or token.startswith("your_"):
        raise GitHubPRError("GITHUB_BOT_TOKEN is not configured", "GITHUB_TOKEN_MISSING", 500)
    return token


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        base_url=API,
        timeout=30,
        headers={
            "Authorization": f"Bearer {_token()}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "QuantumPatch-Bot",
        },
    )


async def _gh(client: httpx.AsyncClient, method: str, url: str, ok: tuple[int, ...] = (200, 201), **kw):
    resp = await client.request(method, url, **kw)
    if resp.status_code not in ok:
        try:
            msg = resp.json().get("message", resp.text)
        except ValueError:
            msg = resp.text
        code = {401: "GITHUB_UNAUTHORIZED", 403: "GITHUB_FORBIDDEN", 404: "GITHUB_NOT_FOUND",
                422: "GITHUB_UNPROCESSABLE"}.get(resp.status_code, "GITHUB_API_ERROR")
        raise GitHubPRError(f"GitHub {method} {url} -> {resp.status_code}: {msg}", code,
                            502 if resp.status_code >= 500 else 400)
    return resp.json() if resp.content else {}


async def _resolve_target(client: httpx.AsyncClient, owner: str, repo: str) -> tuple[str, str, str]:
    """Return (full_name, default_branch, note). Forks into the bot account if no push access."""
    info = await _gh(client, "GET", f"/repos/{owner}/{repo}")
    if info.get("permissions", {}).get("push"):
        return info["full_name"], info["default_branch"], "direct"
    me = (await _gh(client, "GET", "/user"))["login"]
    await _gh(client, "POST", f"/repos/{owner}/{repo}/forks", ok=(200, 201, 202),
              json={"default_branch_only": True})
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        resp = await client.get(f"/repos/{me}/{repo}")
        if resp.status_code == 200:
            fork = resp.json()
            ref = await client.get(f"/repos/{me}/{repo}/git/ref/heads/{fork['default_branch']}")
            if ref.status_code == 200:
                return fork["full_name"], fork["default_branch"], f"forked {owner}/{repo} -> {me}/{repo}"
        await asyncio.sleep(2)
    raise GitHubPRError("Timed out waiting for the bot fork to become ready", "GITHUB_FORK_TIMEOUT", 504)


# ------------------------------------------------------------------------ content

def _risk_badge(f: Finding) -> str:
    return {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}.get(f.severity.value, "⚪")


def build_migration_plan(scan: ScanDetail) -> str:
    active = [f for f in scan.findings if not f.is_false_positive]
    lines = [
        "# QuantumPatch — Post-Quantum Migration Plan",
        "",
        f"- **Repository:** {scan.repo_url}",
        f"- **Compliance profile:** {scan.compliance_profile} · data shelf-life {scan.data_shelf_life_years} years",
        f"- **Quantum readiness:** {scan.before_score} → {scan.after_score}",
        "",
    ]
    for wave in (1, 2, 3):
        wf = [f for f in active if f.migration_wave == wave]
        if not wf:
            continue
        lines += [f"## Wave {wave}", "", "| | Algorithm | Location | Risk | Target | Tier |", "|---|---|---|---|---|---|"]
        for f in sorted(wf, key=lambda x: -x.risk_score):
            lines.append(f"| {_risk_badge(f)} | {f.algorithm} | `{f.file_path}:{f.line_start}` | {f.risk_score:.0f} "
                         f"| {f.recommended_target} | {f.fix_tier.value} |")
        lines.append("")
    tier2 = [f for f in active if f.fix_tier.value == "tier_2_review" and f.patch_diff]
    if tier2:
        lines += ["## Tier-2 proposed patches (human review required — NOT applied)", ""]
        for f in tier2:
            lines += [f"### {f.algorithm} → {f.recommended_target} (`{f.file_path}:{f.line_start}`)", "",
                      f.ai_reasoning.strip() or "", "", *_fenced_diff(f.patch_diff.rstrip().splitlines()), ""]
    return "\n".join(lines)


def build_pr_body(scan: ScanDetail, applied: list[Finding], note: str) -> str:
    active = [f for f in scan.findings if not f.is_false_positive]
    tier2 = [f for f in active if f.fix_tier.value == "tier_2_review"]
    fps = [f for f in scan.findings if f.is_false_positive]
    body = [
        "## 🛡️ QuantumPatch — Post-Quantum Cryptography Remediation",
        "",
        f"**Quantum readiness score:** `{scan.before_score}` → **`{scan.after_score}`**",
        "",
        f"- {len(applied)} Tier-1 fix(es) auto-applied and self-verified (syntax ✓ + re-scan ✓)",
        f"- {len(tier2)} Tier-2 asymmetric finding(s) documented for human review (never auto-applied)",
        f"- {len(fps)} scanner hit(s) dismissed by the AI analyst as false positives",
        "- CycloneDX 1.6 CBOM: `.quantumpatch/cbom.json` · plan: `.quantumpatch/MIGRATION_PLAN.md`",
        "",
    ]
    if applied:
        body += ["### ✅ Applied fixes", "", "| Algorithm | File | Target | Syntax | Re-scan |", "|---|---|---|---|---|"]
        for f in applied:
            v = f.verification_json if isinstance(f.verification_json, dict) else f.verification_json.model_dump()
            body.append(f"| {f.algorithm} | `{f.file_path}:{f.line_start}` | {f.recommended_target} | "
                        f"{'✓' if v.get('syntax_ok') else '✗'} | {'✓' if v.get('rescan_clean') else '✗'} |")
        body.append("")
    if tier2:
        body += ["### 🔍 Needs review (Tier-2)", ""]
        body += [f"- {_risk_badge(f)} **{f.algorithm}** at `{f.file_path}:{f.line_start}` → {f.recommended_target}"
                 for f in tier2[:15]]
        body.append("")
    body += ["---", f"<sub>Generated by QuantumPatch · scan `{scan.id}` · {note}</sub>"]
    return "\n".join(body)


def _applied_findings(scan: ScanDetail) -> list[Finding]:
    out = []
    for f in scan.findings:
        v = f.verification_json if isinstance(f.verification_json, dict) else f.verification_json.model_dump()
        if not f.is_false_positive and f.fix_tier.value == "tier_1_auto" and f.patch_diff \
                and v.get("syntax_ok") and v.get("rescan_clean"):
            out.append(f)
    return out


# ------------------------------------------------------------ PR decoration (best-effort)

PR_LABELS = ["post-quantum", "quantumpatch"]
MAX_REVIEW_COMMENTS = 10
DECORATE_TIMEOUT_S = 8.0
_TIER2_NOTE = "> ⚠️ **Tier-2: requires human review — not auto-applied.**"

# last decoration outcome, for debugging / demo narration: {"labels": status, "review": mechanism, ...}
last_decoration: dict = {}


def _tier2_review_findings(scan: ScanDetail) -> list[Finding]:
    """Active Tier-2 findings, highest risk first, deduped by (path, line), capped."""
    seen: set[tuple[str, int]] = set()
    out: list[Finding] = []
    for f in sorted(scan.findings, key=lambda x: -x.risk_score):
        if f.is_false_positive or f.fix_tier.value != "tier_2_review" or not f.file_path or f.line_start < 1:
            continue
        key = (f.file_path, f.line_start)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
        if len(out) >= MAX_REVIEW_COMMENTS:
            break
    return out


MAX_DIFF_LINE_CHARS = 300
MAX_REVIEW_BODY_CHARS = 60000  # GitHub limit is 65536


def _fenced_diff(lines: list[str]) -> list[str]:
    """Code fence longer than any backtick run inside, so diff content can never close it early."""
    lines = [ln[:MAX_DIFF_LINE_CHARS] for ln in lines]
    longest = max((len(m) for m in re.findall(r"`+", "\n".join(lines))), default=0)
    fence = "`" * max(3, longest + 1)
    return [f"{fence}diff", *lines, fence]


def _short(text: str, limit: int = 400) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _diff_block(diff: str, max_lines: int = 25) -> list[str]:
    lines = (diff or "").rstrip().splitlines()
    if not lines:
        return []
    if len(lines) > max_lines:
        lines = lines[:max_lines] + [f"# … truncated ({len(lines) - max_lines} more lines)"]
    return ["", "<details><summary>Proposed patch (not applied)</summary>", "", *_fenced_diff(lines),
            "", "</details>"]


def _review_comment_body(f: Finding) -> str:
    sev = f.severity.value.upper()
    parts = [f"{_risk_badge(f)} **{sev}** · **{f.algorithm}** → **{f.recommended_target or 'PQC alternative'}**"]
    if f.standard_ref:
        parts.append(f"<sub>📘 {f.standard_ref}</sub>")
    if f.ai_reasoning.strip():
        parts += ["", _short(f.ai_reasoning)]
    parts += ["", _TIER2_NOTE]
    parts += _diff_block(f.patch_diff)
    return "\n".join(parts)


def _tier2_summary_md(findings: list[Finding], full_name: str, ref_sha: str, header: str) -> str:
    """Markdown table + per-finding details with clickable permalinks to the exact lines."""
    rows = [header, "", "| | Severity | Algorithm | Location | Recommended | Standard |", "|---|---|---|---|---|---|"]
    for f in findings:
        url = f"https://github.com/{full_name}/blob/{ref_sha}/{f.file_path}#L{f.line_start}"
        rows.append(f"| {_risk_badge(f)} | {f.severity.value} | {f.algorithm} | [`{f.file_path}:{f.line_start}`]({url}) "
                    f"| {f.recommended_target or '—'} | {f.standard_ref or '—'} |")
    rows += ["", _TIER2_NOTE, ""]
    for f in findings:
        if not (f.ai_reasoning.strip() or f.patch_diff.strip()):
            continue
        rows += [f"<details><summary>{_risk_badge(f)} <b>{f.algorithm}</b> at <code>{f.file_path}:{f.line_start}</code>"
                 "</summary>", ""]
        if f.ai_reasoning.strip():
            rows += [_short(f.ai_reasoning), ""]
        diff = (f.patch_diff or "").rstrip().splitlines()
        if diff:
            if len(diff) > 25:
                diff = diff[:25] + [f"# … truncated ({len(diff) - 25} more lines)"]
            rows += [*_fenced_diff(diff), ""]
        rows += ["</details>", ""]
    rows.append("<sub>🤖 QuantumPatch AI review · asymmetric (Shor-vulnerable) crypto is never auto-patched</sub>")
    out = "\n".join(rows)
    return out if len(out) <= MAX_REVIEW_BODY_CHARS else out[:MAX_REVIEW_BODY_CHARS] + "\n\n(truncated)"


async def _add_labels(client: httpx.AsyncClient, full_name: str, number: int) -> int:
    resp = await client.post(f"/repos/{full_name}/issues/{number}/labels", json={"labels": PR_LABELS})
    return resp.status_code


async def _post_tier2_review(client: httpx.AsyncClient, scan: ScanDetail, full_name: str, number: int,
                             head_sha: str, base_sha: str, pr_paths: set[str]) -> str:
    """ONE review (event COMMENT). Its body carries the Tier-2 table with permalinks to the exact lines; findings
    in files this PR touches also get inline line comments. GitHub only accepts line comments inside the PR diff
    (else 422), so on rejection the review is re-posted body-only; last resort a plain conversation comment."""
    findings = _tier2_review_findings(scan)
    if not findings:
        return "none"
    url = f"/repos/{full_name}/pulls/{number}/reviews"
    summary = _tier2_summary_md(findings, full_name, base_sha,
                                f"### 🔍 QuantumPatch — {len(findings)} Tier-2 finding(s) need human review")
    inline = [f for f in findings if f.file_path in pr_paths]
    first = "skipped"
    if inline:
        resp = await client.post(url, json={
            "commit_id": head_sha, "event": "COMMENT", "body": summary,
            "comments": [{"path": f.file_path, "line": f.line_start, "side": "RIGHT",
                          "body": _review_comment_body(f)} for f in inline],
        })
        if resp.status_code in (200, 201):
            return f"inline_review ({len(inline)} line comment(s))"
        first = str(resp.status_code)
    resp = await client.post(url, json={"commit_id": head_sha, "event": "COMMENT", "body": summary})
    if resp.status_code in (200, 201):
        return f"review_body (inline -> {first})"
    second = resp.status_code
    resp = await client.post(f"/repos/{full_name}/issues/{number}/comments", json={"body": summary})
    return f"issue_comment (inline -> {first}, review_body -> {second}, comment -> {resp.status_code})"


async def _decorate_pr(client: httpx.AsyncClient, scan: ScanDetail, full_name: str, number: int,
                       head_sha: str, base_sha: str, pr_paths: set[str]) -> None:
    """Labels + Tier-2 review comments. Never raises: the PR already exists, this is polish."""
    global last_decoration

    async def safe(coro):
        try:
            return await coro
        except Exception as exc:  # noqa: BLE001 - best-effort by design
            return f"error: {type(exc).__name__}"

    try:
        labels, review = await asyncio.wait_for(asyncio.gather(
            safe(_add_labels(client, full_name, number)),
            safe(_post_tier2_review(client, scan, full_name, number, head_sha, base_sha, pr_paths)),
        ), timeout=DECORATE_TIMEOUT_S)
        last_decoration = {"pr": number, "labels": labels, "review": review}
    except Exception as exc:  # noqa: BLE001
        last_decoration = {"pr": number, "error": type(exc).__name__}


# --------------------------------------------------------------------------- main

async def create_pull_request(scan: ScanDetail, req: GitHubPRRequest | None = None) -> GitHubPRResponse:
    req = req or GitHubPRRequest()
    owner, repo = parse_github_url(scan.repo_url)
    status = getattr(scan.status, "value", scan.status)
    if status == "error" or not scan.repo_local_path:
        raise GitHubPRError("Scan did not complete successfully; re-run the scan before opening a PR.",
                            "SCAN_NOT_READY", 409)
    if not [f for f in scan.findings if not f.is_false_positive]:
        raise GitHubPRError("No confirmed findings to put in a pull request.", "NOTHING_TO_PR", 409)
    applied = _applied_findings(scan) if req.include_tier_1_patches else []

    files: dict[str, str] = {}
    if req.include_tier_1_patches and scan.repo_local_path and Path(scan.repo_local_path).exists():
        for rel in await asyncio.to_thread(changed_files, scan.repo_local_path):
            path = safe_path(scan.repo_local_path, rel)
            files[rel] = await asyncio.to_thread(path.read_text, encoding="utf-8", errors="replace")
    cbom = scan.cbom_json or build_cbom(scan)
    files[".quantumpatch/cbom.json"] = json.dumps(cbom, indent=2) + "\n"
    files[".quantumpatch/MIGRATION_PLAN.md"] = build_migration_plan(scan) + "\n"

    title = req.title or f"QuantumPatch: post-quantum crypto remediation ({len(applied)} verified fixes + CBOM)"
    branch = f"quantumpatch/pqc-{scan.id}"

    async with _client() as client:
        full_name, base_branch, note = await _resolve_target(client, owner, repo)
        base_ref = await _gh(client, "GET", f"/repos/{full_name}/git/ref/heads/{base_branch}")
        base_sha = base_ref["object"]["sha"]
        base_commit = await _gh(client, "GET", f"/repos/{full_name}/git/commits/{base_sha}")

        tree = await _gh(client, "POST", f"/repos/{full_name}/git/trees", json={
            "base_tree": base_commit["tree"]["sha"],
            "tree": [{"path": p, "mode": "100644", "type": "blob", "content": c} for p, c in files.items()],
        })
        commit = await _gh(client, "POST", f"/repos/{full_name}/git/commits", json={
            "message": f"{title}\n\nGenerated by QuantumPatch (scan {scan.id}).",
            "tree": tree["sha"],
            "parents": [base_sha],
        })
        resp = await client.post(f"/repos/{full_name}/git/refs",
                                 json={"ref": f"refs/heads/{branch}", "sha": commit["sha"]})
        if resp.status_code == 422:  # branch exists from an earlier attempt -> new unique branch
            branch = f"{branch}-{int(time.time())}"
            await _gh(client, "POST", f"/repos/{full_name}/git/refs",
                      json={"ref": f"refs/heads/{branch}", "sha": commit["sha"]})
        elif resp.status_code not in (200, 201):
            raise GitHubPRError(f"Could not create branch: {resp.text}", "GITHUB_API_ERROR")

        pr = await _gh(client, "POST", f"/repos/{full_name}/pulls", json={
            "title": title,
            "head": branch,
            "base": base_branch,
            "body": build_pr_body(scan, applied, note),
            "maintainer_can_modify": True,
        })
        await _decorate_pr(client, scan, full_name, pr["number"], commit["sha"], base_sha, set(files))
    return GitHubPRResponse(scan_id=scan.id, pr_url=pr["html_url"], branch_name=branch, title=title)


async def open_pr(scan_id: str, req: GitHubPRRequest | None = None) -> GitHubPRResponse:
    """Route-facing helper: load scan, open PR, persist pr_url, emit trace events."""
    from app import db

    scan = await db.get_scan(scan_id)
    if scan is None:
        raise GitHubPRError(f"Scan {scan_id} not found", "SCAN_NOT_FOUND", 404)
    await db.emit_event(scan_id, "tool_call", "github_pr", "Opening GitHub pull request", tool_name="github_pr")
    try:
        result = await create_pull_request(scan, req)
    except GitHubPRError as exc:
        await db.emit_event(scan_id, "error", "github_pr", exc.detail, payload={"code": exc.code})
        raise
    await db.update_scan(scan_id, pr_url=result.pr_url)
    await db.emit_event(scan_id, "observation", "github_pr", f"Pull request opened: {result.pr_url}",
                        tool_name="github_pr", payload=result.model_dump())
    return result


async def check_token() -> dict:
    """Quick sanity check for tonight's checklist: returns login + scopes."""
    async with _client() as client:
        resp = await client.get("/user")
        if resp.status_code != 200:
            raise GitHubPRError(f"Token check failed: {resp.status_code} {resp.text}", "GITHUB_UNAUTHORIZED", 401)
        return {"login": resp.json()["login"], "scopes": resp.headers.get("x-oauth-scopes", "(fine-grained)")}


async def create_pr(scan: ScanDetail, title: str | None = None) -> dict:
    """Adapter contract: returns {"scan_id", "pr_url", "branch_name", "title"}."""
    resp = await create_pull_request(scan, GitHubPRRequest(title=title))
    return resp.model_dump()
