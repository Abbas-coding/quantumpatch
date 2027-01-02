"""Scans started by GitHub: a pull request's scan analyses that pull request's head commit (not the default branch),
pushes are scanned only on the default branch, and a pull request's scan never becomes a fix pull request against
the default branch."""

from __future__ import annotations

import hashlib
import hmac
import importlib
import json

import httpx
import pytest

from app import db
from app.main import app

scan_graph = importlib.import_module("app.graphs.scan_graph")
github_pr = importlib.import_module("app.github_pr")

HEAD = "a1" * 20
REPO = {"full_name": "o/r", "html_url": "https://github.com/o/r", "default_branch": "trunk"}


@pytest.fixture
async def org(monkeypatch: pytest.MonkeyPatch) -> dict:
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "hook")
    dispatched: list = []

    async def dispatch(**kw):
        dispatched.append(kw)
    monkeypatch.setattr("app.api.routers.webhooks.dispatch_scan", dispatch)
    await db.init_db()
    org = await db.create_org(name="Acme", slug="acme", plan="pro")
    await db.upsert_vcs_installation(installation_id=9, account_login="o", org_id=org["id"])
    org["dispatched"] = dispatched
    return org


async def webhook(event: str, payload: dict) -> dict:
    body = json.dumps({"installation": {"id": 9}, "repository": REPO, **payload}).encode()
    sig = "sha256=" + hmac.new(b"hook", body, hashlib.sha256).hexdigest()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        r = await c.post("/api/webhooks/github", content=body,
                         headers={"X-GitHub-Event": event, "X-Hub-Signature-256": sig})
    assert r.status_code == 202, r.text
    return r.json()


@pytest.mark.parametrize("payload", [
    {"ref": "refs/heads/feature", "after": HEAD},                 # another branch: its pull request covers it
    {"ref": "refs/heads/main", "after": HEAD},                    # "main" isn't this repository's default branch
    {"ref": "refs/tags/v1", "after": HEAD},
    {"ref": "refs/heads/trunk", "after": "0" * 40, "deleted": True},
    {"after": HEAD},
])
async def test_only_pushes_to_the_default_branch_are_scanned(org: dict, payload: dict) -> None:
    res = await webhook("push", payload)
    assert res["ignored"] is True and res["reason"] == "not a push to the default branch"
    assert org["dispatched"] == []


async def test_a_push_to_the_default_branch_scans_the_pushed_commit(org: dict) -> None:
    res = await webhook("push", {"ref": "refs/heads/trunk", "after": HEAD, "before": "b2" * 20})
    meta = await db.get_scan_tenant_meta(res["scan_id"])
    assert meta["commit_sha"] == HEAD and meta["pr_number"] is None


async def test_the_pull_request_head_is_what_gets_cloned(org: dict, monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    res = await webhook("pull_request", {"action": "synchronize", "pull_request": {
        "number": 14, "head": {"sha": HEAD}, "base": {"sha": "b2" * 20}}})
    cloned: list = []

    async def clone(url: str, sid: str, token: str | None = None, commit: str | None = None):
        cloned.append((url, commit))
        return tmp_path
    monkeypatch.setattr(scan_graph, "clone_repo", clone)
    await scan_graph.recon_node({"scan_id": res["scan_id"], "repo_url": "https://github.com/o/r"})
    assert cloned == [("https://github.com/o/r", HEAD)]
    events = [e.message for e in await db.list_trace_events(res["scan_id"])]
    assert f"Scanning pull request #14: commit {HEAD[:12]}" in events


async def test_a_manual_scan_still_clones_the_default_branch(org: dict, monkeypatch: pytest.MonkeyPatch,
                                                             tmp_path) -> None:
    scan_id = await db.create_scan("https://github.com/o/r", org_id=org["id"])
    cloned: list = []

    async def clone(url: str, sid: str, token: str | None = None, commit: str | None = None):
        cloned.append(commit)
        return tmp_path
    monkeypatch.setattr(scan_graph, "clone_repo", clone)
    await scan_graph.recon_node({"scan_id": scan_id, "repo_url": "https://github.com/o/r"})
    assert cloned == [None]


async def test_a_pull_request_scan_never_opens_a_fix_pull_request(org: dict) -> None:
    scan_id = await db.create_scan("https://github.com/o/r", org_id=org["id"], commit_sha=HEAD, pr_number=14,
                                   trigger_type="github_pull_request")
    scan = await db.get_scan(scan_id)
    for attempt in (github_pr.create_pull_request(scan),
                    github_pr.create_tier2_pull_request(scan, "tier2a-0123456789ab")):
        with pytest.raises(github_pr.GitHubPRError) as err:
            await attempt
        assert err.value.code == "PULL_REQUEST_SCAN" and err.value.status_code == 409
        assert "pull request #14" in err.value.detail
