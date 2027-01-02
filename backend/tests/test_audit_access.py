"""Access that must end, limits that must hold and answers that must not be trusted: one test per audit finding."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import importlib
import json
import os
import subprocess
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from app import db, worker
from app.graphs.triage import carry_over
from app.llm_access import _post_bounded
from app.main import app
from app.schemas import Finding
from quantumpatch_engine import scan_text

from tests.auth_helpers import PASSWORD, sign_in_new_user

fix_graph = importlib.import_module("app.graphs.fix_graph")


@pytest.fixture(autouse=True)
def production_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("QP_DEV_MODE", "false")
    monkeypatch.setenv("QP_PUBLIC_URL", "https://test")


@pytest.fixture
async def org() -> dict:
    await db.init_db()
    return await db.create_org(name="Acme", slug="acme", plan="pro")


def client() -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://test")


async def call(who, method: str, path: str, **kw) -> httpx.Response:
    headers = who if isinstance(who, dict) else who.headers()
    async with client() as c:
        return await c.request(method, path, headers=headers, **kw)


async def new_key(who, role: str, **extra) -> dict:
    r = await call(who, "POST", "/api/api-keys", json={"name": role, "role": role, **extra})
    assert r.status_code == 201, r.text
    return r.json()


async def test_removing_a_member_ends_their_keys_and_invitations(org) -> None:
    owner = await sign_in_new_user("owner@example.com", org["id"], "owner")
    admin = await sign_in_new_user("admin@example.com", org["id"], "admin")
    mine, theirs = await new_key(owner, "admin"), await new_key(admin, "admin", scopes=["*"])
    # A key made with their key is theirs too
    child = await new_key({"X-API-Key": theirs["token"]}, "viewer")
    invited = await call(admin, "POST", "/api/orgs/current/invites", json={"email": "x@example.com", "role": "viewer"})
    assert invited.status_code == 201
    assert (await call(owner, "DELETE", f"/api/orgs/current/members/{admin.user.id}")).status_code == 200
    for key, expected in ((mine, 200), (theirs, 401), (child, 401)):
        assert (await call({"X-API-Key": key["token"]}, "GET", "/api/orgs/current")).status_code == expected
    assert (await call(owner, "GET", "/api/orgs/current/invites")).json() == []


async def test_a_demotion_only_ends_what_is_above_the_new_role(org) -> None:
    owner = await sign_in_new_user("owner@example.com", org["id"], "owner")
    admin = await sign_in_new_user("admin@example.com", org["id"], "admin")
    high, low = await new_key(admin, "admin"), await new_key(admin, "viewer")
    r = await call(owner, "PATCH", f"/api/orgs/current/members/{admin.user.id}", json={"role": "viewer"})
    assert r.status_code == 200, r.text
    assert (await call({"X-API-Key": high["token"]}, "GET", "/api/orgs/current")).status_code == 401
    assert (await call({"X-API-Key": low["token"]}, "GET", "/api/orgs/current")).status_code == 200


async def test_an_admin_cannot_touch_what_belongs_to_an_owner(org) -> None:
    owner = await sign_in_new_user("owner@example.com", org["id"], "owner")
    admin = await sign_in_new_user("admin@example.com", org["id"], "admin")
    key = await new_key(owner, "owner")
    assert (await call(admin, "DELETE", f"/api/api-keys/{key['id']}")).status_code == 403
    invite = (await call(owner, "POST", "/api/orgs/current/invites",
                         json={"email": "x@example.com", "role": "owner"})).json()
    assert (await call(admin, "DELETE", f"/api/orgs/current/invites/{invite['id']}")).status_code == 403
    # The role is checked again where the change is made: the owner was promoted after the first check
    assert await db.change_membership(org["id"], owner.user.id, None, actor_role="admin") == "role_too_high"


async def test_a_key_with_some_scopes_cannot_invite_its_holder(org) -> None:
    owner = await sign_in_new_user("owner@example.com", org["id"], "owner")
    key = await new_key(owner, "admin", scopes=["manage", "read"])
    r = await call({"X-API-Key": key["token"]}, "POST", "/api/orgs/current/invites",
                   json={"email": "x@example.com", "role": "admin"})
    assert r.status_code == 403 and r.json()["code"] == "SCOPE_TOO_LOW"


async def test_organizations_per_person_are_limited(org, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("QP_MAX_ORGS_PER_USER", "2")
    owner = await sign_in_new_user("owner@example.com", org["id"], "owner")
    codes = [(await call(owner, "POST", "/api/orgs", json={"name": f"O{i}", "slug": f"o{i}"})).status_code for i in range(3)]
    assert codes[0] in (200, 201) and codes[1:] == [403, 403]


async def test_key_limit_holds_for_requests_at_the_same_time(org, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.api.routers import orgs

    limits = {**orgs.get_plan_limits("pro"), "api_keys_limit": 2}
    monkeypatch.setattr(orgs, "get_plan_limits", lambda plan: limits)
    owner = await sign_in_new_user("owner@example.com", org["id"], "owner")
    answers = await asyncio.gather(*(call(owner, "POST", "/api/api-keys", json={"name": "key", "role": "viewer"})
                                     for _ in range(6)))
    assert sorted(r.status_code for r in answers) == [201, 201, 403, 403, 403, 403]


async def test_guesses_sent_at_once_are_counted_one_by_one(org, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.api.routers import auth

    monkeypatch.setattr(auth, "MAX_FAILURES_PER_ACCOUNT", 3)
    await sign_in_new_user("owner@example.com", org["id"], "owner")
    answers = await asyncio.gather(*(call({}, "POST", "/api/auth/login", json={"email": "owner@example.com", "password": f"wrong {i}"})
                                     for i in range(8)))
    assert sorted(r.status_code for r in answers) == [401] * 3 + [429] * 5


async def test_a_reset_of_an_unverified_account_removes_other_ways_in(org) -> None:
    user = await db.create_user("victim@example.com", "V", None, email_verified=False)
    await db.link_identity(user.id, db.NewIdentity(provider="github", provider_user_id="666", email="a@example.com",
                                                   login="attacker"))
    token = await db.create_auth_token(user.id, db.PASSWORD_RESET)
    r = await call({}, "POST", "/api/auth/password/reset", json={"token": token, "password": PASSWORD})
    assert r.status_code == 200, r.text
    assert await db.list_identities(user.id) == []


async def test_an_account_made_by_the_inviter_is_handed_over_by_a_reset(org) -> None:
    """The inviting admin sees the link, so they could make the account and connect their own GitHub to it."""
    token, _ = await db.create_invite(org["id"], "victim@example.com", "developer", None)
    r = await call({}, "POST", "/api/invites/accept", json={"token": token, "password": "the inviter knows this 1"})
    assert r.status_code == 200, r.text
    user = await db.get_user_by_email("victim@example.com")
    await db.link_identity(user.id, db.NewIdentity(provider="github", provider_user_id="667", email="a@example.com",
                                                   login="attacker"))
    reset = await db.create_auth_token(user.id, db.PASSWORD_RESET)
    assert (await call({}, "POST", "/api/auth/password/reset", json={"token": reset, "password": PASSWORD})).status_code == 200
    assert await db.list_identities(user.id) == [] and (await db.get_user(user.id)).email_verified


async def test_first_run_setup_can_need_a_token(monkeypatch: pytest.MonkeyPatch) -> None:
    await db.init_db()
    monkeypatch.setenv("QP_SETUP_TOKEN", "from-the-server")
    assert (await call({}, "GET", "/api/auth/setup-status")).json()["setup_token_required"] is True
    body = {"email": "first@example.com", "password": PASSWORD}
    assert (await call({}, "POST", "/api/auth/setup", json=body)).json()["code"] == "SETUP_TOKEN_WRONG"
    assert (await call({}, "POST", "/api/auth/setup", json={**body, "setup_token": "from-the-server"})).status_code == 201


async def test_a_stored_ai_key_stays_with_its_server(org, monkeypatch: pytest.MonkeyPatch) -> None:
    import base64

    monkeypatch.setenv("QP_MASTER_KEY", base64.b64encode(b"k" * 32).decode())
    fields = {"label": "P", "preset": "custom", "base_url": "https://ai.example.com/v1", "fast_model": "a", "strong_model": "b"}
    p = await db.create_provider(org["id"], "primary", fields, "sk-secret", None)
    assert await db.update_provider(org["id"], p["id"], {"base_url": "https://AI.example.com:443/v2"}, None)
    with pytest.raises(db.KeyNeededError):
        await db.update_provider(org["id"], p["id"], {"base_url": "https://evil.example.net/v1"}, None)
    assert await db.update_provider(org["id"], p["id"], {"base_url": "https://evil.example.net/v1"}, "other")


async def test_an_ai_servers_answer_is_read_up_to_a_limit() -> None:
    async def endless():
        while True:
            yield b"x" * 8192

    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=endless()))) as c:
        with pytest.raises(httpx.DecodingError):
            await asyncio.wait_for(_post_bounded(c, "https://ai.example.com", {}, {}), 5)


async def test_an_unknown_compliance_profile_is_refused(org) -> None:
    owner = await sign_in_new_user("owner@example.com", org["id"], "owner")
    r = await call(owner, "POST", "/api/scans", json={"repo_url": "https://github.com/o/r", "compliance_profile": "X; curl evil"})
    assert r.status_code == 422


async def test_a_webhook_keeps_the_repositorys_settings(org) -> None:
    kw = {"org_id": org["id"], "full_name": "o/r", "repo_url": "https://github.com/o/r"}
    await db.upsert_repository(**kw, compliance_profile="CNSA_2_0", data_shelf_life_years=25)
    after = await db.upsert_repository(**kw)
    assert (after["compliance_profile"], after["data_shelf_life_years"]) == ("CNSA_2_0", 25)


async def test_nul_characters_are_stored_as_text(org) -> None:
    scan_id = await db.create_scan("https://github.com/o/r", org_id=org["id"])
    await db.save_findings(scan_id, [Finding(id="nul1", scan_id=scan_id, file_path="a.c", line_start=1, line_end=1, language="c",
                                             algorithm="MD5", code_snippet="a\0b", verification_json={"errors": ["x\0y"]})])
    [f] = (await db.get_scan(scan_id)).findings
    assert "\0" not in f.code_snippet and "b" in f.code_snippet


@pytest.mark.skipif(not os.getenv("TEST_DATABASE_URL", "").startswith("postgresql"), reason="the job queue needs PostgreSQL")
async def test_a_job_that_runs_too_long_is_stopped(org, monkeypatch: pytest.MonkeyPatch) -> None:
    async def forever(job) -> None:
        await asyncio.sleep(60)

    monkeypatch.setattr(worker, "MAX_JOB_SECONDS", 0.2)
    monkeypatch.setattr(worker, "process_job", forever)
    scan_id = await db.create_scan("https://github.com/o/r", org_id=org["id"])
    await db.enqueue_job("scan", {"scan_id": scan_id, "repo_url": "https://github.com/o/r"})
    await asyncio.wait_for(worker.run_one_job("w1"), 10)
    scan = await db.get_scan(scan_id)
    assert getattr(scan.status, "value", scan.status) == "error"
    assert await db.claim_job("w2", 60) is None      # not tried again


def test_a_copied_verdict_keeps_its_own_data_impact() -> None:
    verdict = Finding(id="a", scan_id="s", file_path="etag.py", line_start=1, line_end=1, language="python", algorithm="MD5",
                      fix_tier="tier_1_auto", data_impact="none")
    copy = carry_over(verdict, {"id": "b", "file_path": "users.py", "line_start": 9, "fix_tier": "tier_2_review",
                                "data_impact": "stored", "data_impact_reason": "password", "data_impact_plan": "rehash"})
    assert (copy.fix_tier.value, copy.data_impact, copy.data_impact_plan) == ("tier_2_review", "stored", "rehash")


# --------------------------------------------------------------------------- patches

SOURCE = "import hashlib\na = hashlib.md5(b'x').hexdigest()\nkey = hashlib.sha1(b'y').hexdigest()\n"


def git_repo(tmp_path: Path, source: str) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(source)
    (repo / "other.py").write_text("x = 1\n")
    for cmd in (["init", "-q"], ["add", "."], ["-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "x"]):
        subprocess.run(["git", *cmd], cwd=repo, check=True)
    return repo


@pytest.mark.parametrize(("patched", "problem"), [
    (SOURCE.replace("md5", "sha256"), ""),
    ("import os\n" + SOURCE.replace("md5", "sha256"), ""),
    ("import evilpkg\n" + SOURCE.replace("md5", "sha256"), "evilpkg"),
    (SOURCE.replace("md5", "sha1"), "SHA-1"),
    (SOURCE.replace("md5", "sha256") + "y = 2\n" * 200, "away from"),
])
def test_an_ai_patch_only_changes_what_the_finding_is_about(tmp_path: Path, patched: str, problem: str) -> None:
    f = Finding(id="a", scan_id="s", file_path="app.py", line_start=2, line_end=2, language="python", algorithm="MD5")
    found = fix_graph.ai_patch_problem(str(git_repo(tmp_path, SOURCE)), f, SOURCE, patched)
    assert (found == "") if not problem else problem in found


async def make_scan(repo: Path) -> str:
    await db.init_db()
    scan_id = await db.create_scan("https://github.com/o/r")
    await db.update_scan(scan_id, repo_local_path=str(repo), status="done")
    await db.save_findings(scan_id, [c.to_finding(scan_id).model_copy(update={"id": f"{scan_id[:6]}_{c.id}"})
                                     for c in scan_text("app.py", (repo / "app.py").read_text()) if not c.likely_noise])
    return scan_id


async def test_a_fix_run_that_breaks_leaves_no_files_behind(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = git_repo(tmp_path, SOURCE)
    scan_id = await make_scan(repo)
    (repo / "other.py").write_text("left by a killed run\n")

    async def broken(**_) -> dict:
        assert (repo / "app.py").read_text() != SOURCE       # the patch was written by now
        raise RuntimeError("no more")

    monkeypatch.setattr(fix_graph, "verify_file", broken)
    with pytest.raises(RuntimeError):
        await fix_graph.run_fix_pipeline(scan_id)
    assert (repo / "app.py").read_text() == SOURCE and (repo / "other.py").read_text() == "x = 1\n"


async def test_a_failed_patch_leaves_the_file_and_the_good_fix_stays(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = git_repo(tmp_path, SOURCE)
    scan_id = await make_scan(repo)
    real = fix_graph._finding_still_present

    monkeypatch.setattr(fix_graph, "_finding_still_present", lambda root, f: f.algorithm == "SHA-1" or real(root, f))
    await fix_graph.run_fix_pipeline(scan_id)
    text = (repo / "app.py").read_text()
    assert "sha256(b'x')" in text and "sha1(b'y')" in text
    after = {f.algorithm: f.verification_json for f in (await db.get_scan(scan_id)).findings}
    assert after["SHA-1"].reverted and not after["MD5"].reverted


async def test_the_bot_token_is_for_named_repositories_once_there_are_several_organizations(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    github_pr = importlib.import_module("app.github_pr")
    for name in ("GITHUB_APP_ID", "GITHUB_APP_PRIVATE_KEY", "QP_BOT_TOKEN_REPOS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GITHUB_BOT_TOKEN", "ghp_x")
    await db.init_db()
    org = await db.create_org(name="Acme", slug="acme")
    scan = await db.get_scan(await db.create_scan("https://github.com/o/r", org_id=org["id"]))
    with pytest.raises(github_pr.GitHubPRError) as err:
        await github_pr._credentials(scan, "o", "r")
    assert err.value.code == "GITHUB_REPO_NOT_ALLOWED"
    monkeypatch.setenv("QP_BOT_TOKEN_REPOS", "other:o/r, acme:O/*")
    assert await github_pr._credentials(scan, "o", "r") == ("ghp_x", "token")


# --------------------------------------------------------------------------- sign-in methods over their lifetime


async def test_a_sign_in_that_checked_the_old_password_gets_no_session_after_a_reset(org) -> None:
    user = (await sign_in_new_user("owner@example.com", org["id"], "owner")).user
    assert await db.set_password(user.id, "new-hash") == 1
    assert await db.create_session(user.id, org["id"], password_hash=user.password_hash) is None
    # Nor can a password change that was already under way undo the reset
    assert await db.set_password(user.id, "attackers", old_hash=user.password_hash) is None
    assert (await db.get_user(user.id)).password_hash == "new-hash"
    assert await db.create_session(user.id, org["id"], password_hash="new-hash") is not None


async def test_changing_the_password_ends_earlier_reset_links(org) -> None:
    owner = await sign_in_new_user("owner@example.com", org["id"], "owner")
    token = await db.create_auth_token(owner.user.id, db.PASSWORD_RESET)
    r = await call(owner, "POST", "/api/auth/password/change",
                   json={"current_password": PASSWORD, "new_password": "another long passphrase here"})
    assert r.status_code == 200, r.text
    r = await call({}, "POST", "/api/auth/password/reset", json={"token": token, "password": PASSWORD})
    assert r.json()["code"] == "INVALID_TOKEN"


async def test_connecting_github_needs_more_than_a_session(org, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_ID", "id")
    monkeypatch.setenv("GITHUB_OAUTH_CLIENT_SECRET", "secret")
    owner = await sign_in_new_user("owner@example.com", org["id"], "owner")
    start = "/api/auth/github/start"
    assert (await call(owner, "POST", start, json={"intent": "link"})).json()["code"] == "WRONG_PASSWORD"
    assert (await call(owner, "POST", start, json={"intent": "link", "current_password": PASSWORD})).status_code == 200


async def test_a_first_password_needs_a_recent_sign_in(org, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.api import auth_common

    owner = await sign_in_new_user("owner@example.com", org["id"], "owner")
    await db.update_user(owner.user.id, password_hash=None)       # signs in with GitHub only
    body = {"new_password": "another long passphrase here"}
    monkeypatch.setattr(auth_common, "RECENT_SIGN_IN", timedelta(0))
    assert (await call(owner, "POST", "/api/auth/password/change", json=body)).json()["code"] == "SIGN_IN_AGAIN"
    monkeypatch.setattr(auth_common, "RECENT_SIGN_IN", timedelta(minutes=15))
    assert (await call(owner, "POST", "/api/auth/password/change", json=body)).status_code == 200


async def test_disconnecting_github_signs_other_browsers_out(org) -> None:
    owner = await sign_in_new_user("owner@example.com", org["id"], "owner")
    await db.link_identity(owner.user.id, db.NewIdentity(provider="github", provider_user_id="7", login="o"))
    other, _ = await db.create_session(owner.user.id, org["id"])
    r = await call(owner, "DELETE", "/api/account/identities/github")
    assert r.status_code == 200 and r.json()["other_sessions_revoked"] == 1
    assert await db.get_session_by_token(other) is None and await db.get_session_by_token(owner.session_token)


async def test_revoking_a_key_ends_the_keys_made_with_it(org) -> None:
    owner = await sign_in_new_user("owner@example.com", org["id"], "owner")
    parent, unrelated = await new_key(owner, "admin", scopes=["*"]), await new_key(owner, "viewer")
    child = await new_key({"X-API-Key": parent["token"]}, "admin", scopes=["*"])
    grandchild = await new_key({"X-API-Key": child["token"]}, "viewer")
    r = await call(owner, "DELETE", f"/api/api-keys/{parent['id']}")
    assert r.status_code == 200 and r.json()["revoked"] == 3
    for key, expected in ((parent, 401), (child, 401), (grandchild, 401), (unrelated, 200)):
        assert (await call({"X-API-Key": key["token"]}, "GET", "/api/orgs/current")).status_code == expected
    # A request that was already past the sign-in check can't leave a key behind either
    assert await db.create_api_key(org["id"], "late", created_by_key_id=parent["id"]) is None


async def test_no_second_invitation_survives_a_removal(org) -> None:
    from app.db.session import _get_sessionmaker
    from app.models import Invite

    owner = await sign_in_new_user("owner@example.com", org["id"], "owner")
    guest = await sign_in_new_user("guest@example.com", None)

    async def two_invites() -> tuple[str, str]:
        first, record = await db.create_invite(org["id"], "guest@example.com", "admin", owner.user.id)
        second, _ = await db.create_invite(org["id"], "guest@example.com", "admin", owner.user.id)
        _, maker = _get_sessionmaker()
        async with maker() as session:      # as two requests at the same moment could leave it
            (await session.get(Invite, record.id)).revoked_at = None
            await session.commit()
        return first, second

    first, second = await two_invites()
    assert await db.accept_invite(await db.get_pending_invite(first), guest.user.id)
    assert await db.get_pending_invite(second) is None
    first, second = await two_invites()
    assert await db.change_membership(org["id"], guest.user.id, None) == "ok"
    assert await db.get_pending_invite(first) is None and await db.get_pending_invite(second) is None


async def test_costs_that_are_not_numbers_are_refused(org) -> None:
    from app.llm_access import OrgLLM

    owner = await sign_in_new_user("owner@example.com", org["id"], "owner")
    async with client() as c:
        r = await c.put("/api/orgs/current/llm/budget", content='{"monthly_budget_usd": NaN}',
                        headers={**owner.headers(), "Content-Type": "application/json"})
    assert r.status_code == 422, r.text
    with pytest.raises(ValueError):
        await db.record_llm_usage(org["id"], float("nan"), source="org", purpose="x")
    access = object.__new__(OrgLLM)
    access.budget_usd, access.spent_usd = 5.0, float("nan")
    assert access.over_budget()


async def test_reset_emails_asked_for_at_once_are_counted(org, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.services import email as mail

    sent: list = []
    monkeypatch.setenv("SMTP_HOST", "smtp.invalid")
    monkeypatch.setenv("SMTP_FROM", "QuantumPatch <qp@example.com>")
    monkeypatch.setattr(mail, "_deliver", sent.append)
    await sign_in_new_user("owner@example.com", org["id"], "owner")
    await asyncio.gather(*(call({}, "POST", "/api/auth/password/forgot", json={"email": "owner@example.com"})
                           for _ in range(8)))
    assert len(sent) == 3


async def test_old_webhook_clones_make_room(org) -> None:
    repo = await db.upsert_repository(org_id=org["id"], full_name="o/r", repo_url="https://github.com/o/r")
    ids = []
    for trigger in ("github_push", "manual", "github_push", "github_push"):
        ids.append(await db.create_scan("https://github.com/o/r", org_id=org["id"], repo_id=repo["id"], trigger_type=trigger))
        await db.update_scan(ids[-1], repo_local_path=f"/x/{len(ids)}", status="done")
    await db.save_findings(ids[2], [Finding(id="fixed", scan_id=ids[2], file_path="a.py", line_start=1, line_end=1,
                                            language="python", algorithm="MD5", patch_diff="--- a")])
    assert await db.superseded_webhook_clones(ids[3]) == [(ids[0], "/x/1")]      # not the manual one, nor the one with fixes
    assert await db.superseded_webhook_clones(ids[1]) == []


async def test_one_fix_run_has_a_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fix_graph, "MAX_FIXES_PER_RUN", 1)
    scan_id = await make_scan(git_repo(tmp_path, SOURCE))
    await fix_graph.run_fix_pipeline(scan_id)
    done = [f.verification_json for f in (await db.get_scan(scan_id)).findings]
    assert [bool(v.skipped) for v in done].count(True) == 1 and any("at most 1" in (v.skip_reason or "") for v in done)


async def test_repository_names_ignore_case(org) -> None:
    first = await db.upsert_repository(org_id=org["id"], full_name="acme/api", repo_url="https://github.com/acme/api")
    again = await db.upsert_repository(org_id=org["id"], full_name="Acme/API", repo_url="https://github.com/Acme/API")
    assert first["id"] == again["id"] and await db.count_org_repositories(org["id"]) == 1


async def test_a_scan_that_failed_cannot_be_fixed(org, tmp_path: Path) -> None:
    owner = await sign_in_new_user("owner@example.com", org["id"], "owner")
    scan_id = await db.create_scan("https://github.com/o/r", org_id=org["id"])
    await db.update_scan(scan_id, repo_local_path=str(tmp_path), status="error")
    r = await call(owner, "POST", f"/api/scans/{scan_id}/fix")
    assert r.status_code == 409 and r.json()["code"] == "SCAN_NOT_READY"
    with pytest.raises(ValueError):
        await fix_graph.run_fix_pipeline(scan_id)


async def test_verdicts_belong_to_the_ai_that_gave_them(org) -> None:
    from app.db.triage_cache import cached_verdicts, remember_verdicts

    how = {"compliance_profile": "NIST_PQC", "data_shelf_life_years": 10}
    await remember_verdicts(org["id"], "u", {"f": {"is_false_positive": True}}, scan_id=None, source="a", **how)
    assert await cached_verdicts(org["id"], "u", ["f"], source="a", **how)
    assert not await cached_verdicts(org["id"], "u", ["f"], source="b", **how)


def test_earlier_fixes_are_set_aside_and_come_back(tmp_path: Path) -> None:
    root = git_repo(tmp_path, SOURCE)
    name = "app.py"
    path = Path(root) / name
    original = path.read_text()
    path.write_text("fixed = 1\n")
    aside = fix_graph._set_aside(str(root))
    assert path.read_text() == original
    fix_graph._restore(str(root), aside)
    assert path.read_text() == "fixed = 1\n"


async def test_a_removed_repository_stays_removed(org) -> None:
    owner = await sign_in_new_user("owner@example.com", org["id"], "owner")
    repo = await db.upsert_repository(org_id=org["id"], full_name="Acme/api", repo_url="https://github.com/Acme/api")
    assert (await call(owner, "DELETE", f"/api/repos/{repo['id']}")).status_code == 200
    assert await db.is_repository_removed(org["id"], "acme/API")
    r = await call(owner, "POST", "/api/repos", json={"repo_url": "https://github.com/acme/api"})
    assert r.status_code == 201 and not await db.is_repository_removed(org["id"], "acme/api")


async def test_deleting_a_suppression_brings_its_findings_back(org) -> None:
    owner = await sign_in_new_user("owner@example.com", org["id"], "owner")
    scan_id = await db.create_scan("https://github.com/o/r", org_id=org["id"])
    await db.save_findings(scan_id, [
        Finding(id=i, scan_id=scan_id, file_path=p, line_start=1, line_end=1, language="python", algorithm="MD5",
                fingerprint=i, ai_reasoning="why") for i, p in (("a", "a.py"), ("b", "b.py"))])
    await db.update_scan(scan_id, status="done", before_score=10.0)

    async def suppress(finding: str, **extra) -> dict:
        r = await call(owner, "POST", "/api/suppressions", json={
            "file_path": f"{finding}.py", "algorithm": "MD5", "reason": "same 100%_reason", "scan_id": scan_id,
            "finding_id": finding, **extra})
        return r.json()

    one, _ = await suppress("a"), await suppress("b")
    high = (await db.get_scan(scan_id)).before_score
    r = await call(owner, "DELETE", f"/api/suppressions/{one['id']}")
    assert r.json()["rescored_scans"] == 1
    scan = await db.get_scan(scan_id)
    assert {f.id: (f.is_false_positive, f.ai_reasoning == "why") for f in scan.findings} == \
        {"a": (False, True), "b": (True, False)}
    assert scan.before_score < high

    old = await suppress("a", expires_at="2020-01-01T00:00:00+00:00")
    assert [s["id"] for s in await db.expired_suppressions()] == [old["id"]]
    from app.services.suppressions import lift_suppression
    assert await lift_suppression(org["id"], old) == 1 and await lift_suppression(org["id"], old) == 0


async def test_two_runs_share_one_budget(org) -> None:
    from app.llm_access import OrgLLM
    from quantumpatch_engine.llm import CostTelemetry

    class Router:
        is_configured = True

    runs = [(OrgLLM(router=Router(), source="org", reason="", org_id=org["id"], budget_usd=1.0), CostTelemetry())
            for _ in range(2)]
    for access, telemetry in runs:
        assert await access.check(telemetry, "fix")
        telemetry.total_cost_usd = 0.6
    assert await runs[0][0].check(runs[0][1], "fix")
    assert not await runs[1][0].check(runs[1][1], "fix")


def test_the_audit_log_shows_provider_prices() -> None:
    from app.api.routers.llm import _prices, _ProviderFields

    assert _prices(_ProviderFields(fast_input_cost_per_1m=0)) == " prices: fast_input_cost=0"
    assert _prices(_ProviderFields(label="x")) == ""


async def test_another_site_cannot_sign_a_browser_out() -> None:
    r = await call({"Origin": "https://evil.example"}, "POST", "/api/auth/logout")
    assert r.status_code == 403 and "set-cookie" not in r.headers


async def test_a_webhook_leaves_a_removed_repository_alone(org, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "hook")

    async def installation(_id: int) -> dict:
        return {"id": None, "org_id": org["id"]}

    monkeypatch.setattr(db, "get_installation_by_github_id", installation)
    repo = await db.upsert_repository(org_id=org["id"], full_name="acme/api", repo_url="https://github.com/acme/api")
    await db.delete_repository(org["id"], repo["id"])
    body = json.dumps({"installation": {"id": 5}, "after": "a" * 40, "ref": "refs/heads/main", "repository": {
        "full_name": "Acme/API", "html_url": "https://github.com/Acme/API"}}).encode()
    signature = "sha256=" + hmac.new(b"hook", body, hashlib.sha256).hexdigest()
    async with client() as c:
        r = await c.post("/api/webhooks/github", content=body, headers={
            "X-GitHub-Event": "push", "X-Hub-Signature-256": signature, "Content-Type": "application/json"})
    assert r.json().get("reason") == "repository was removed", r.text
    assert await db.count_org_repositories(org["id"]) == 0


async def test_a_fix_suppressed_after_it_was_made_blocks_the_pull_request(tmp_path: Path) -> None:
    from app import github_pr

    done = {"syntax_ok": True, "rescan_clean": True}
    scan_id = await make_scan(git_repo(tmp_path, SOURCE))
    findings = (await db.get_scan(scan_id)).findings
    await db.save_findings(scan_id, [f.model_copy(update={
        "patch_diff": "--- a", "verification_json": done, "fix_tier": "tier_1_auto", "is_false_positive": i == 0})
        for i, f in enumerate(findings)])
    await db.update_scan(scan_id, status="done")
    with pytest.raises(github_pr.GitHubPRError) as refused:
        await github_pr.create_pull_request(await db.get_scan(scan_id))
    assert refused.value.code == "FIX_OUTDATED"


async def test_budget_checks_of_one_run_dont_undo_each_other(org, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.llm_access import OrgLLM
    from quantumpatch_engine.llm import CostTelemetry

    class Router:
        is_configured = True

    store = db.record_llm_usage

    async def slowly(*args, **kwargs) -> None:
        await asyncio.sleep(0.05)
        await store(*args, **kwargs)

    monkeypatch.setattr(db, "record_llm_usage", slowly)
    access = OrgLLM(router=Router(), source="org", reason="", org_id=org["id"], budget_usd=0.5)
    telemetry = CostTelemetry()
    telemetry.total_cost_usd = 0.6
    assert await asyncio.gather(access.check(telemetry, "fix"), access.check(telemetry, "fix")) == [False, False]


async def test_a_removed_admins_ai_server_waits_for_a_check(org, monkeypatch: pytest.MonkeyPatch) -> None:
    import app.llm_access as access

    async def allowed(_url: str) -> None:
        return None

    monkeypatch.setattr(access, "check_base_url", allowed)
    owner = await sign_in_new_user("owner@example.com", org["id"], "owner")
    admin = await sign_in_new_user("admin2@example.com", org["id"], "admin")
    fields = {"label": "P", "preset": "custom", "base_url": "https://ai.example.com/v1", "fast_model": "a", "strong_model": "b"}
    p = await db.create_provider(org["id"], "primary", fields, "", admin.user.id)
    assert (await access.llm_for_org(org["id"])).source == "org"
    assert await db.change_membership(org["id"], admin.user.id, "developer") == "ok"
    llm = await access.llm_for_org(org["id"])
    assert llm.source == "none" and "no longer an admin" in llm.reason
    shown = (await call(owner, "GET", "/api/orgs/current/llm")).json()["providers"][0]
    assert shown["needs_review_of"] == "admin2@example.com"
    # a well-known service keeps working, with the same notice
    await db.update_provider(org["id"], p["id"], {"base_url": "https://api.openai.com/v1"}, None)
    assert (await access.llm_for_org(org["id"])).source == "org"
    await db.update_provider(org["id"], p["id"], {"base_url": "https://ai.example.com/v1"}, None)
    r = await call(owner, "PATCH", f"/api/orgs/current/llm/providers/{p['id']}", json={"label": "P"})   # an owner confirms it
    assert r.status_code == 200, r.text
    assert (await access.llm_for_org(org["id"])).source == "org"
    assert (await db.list_providers(org["id"]))[0]["needs_review_of"] is None


async def test_a_reset_withdraws_invitations_and_names_the_keys(org, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.services import email as mail

    sent = []

    async def notice(to: str, what: str) -> bool:
        sent.append((to, what))
        return True

    monkeypatch.setattr(mail, "send_security_notice", notice)
    owner = await sign_in_new_user("owner@example.com", org["id"], "owner")
    await new_key(owner, "developer")
    r = await call(owner, "POST", "/api/orgs/current/invites", json={"email": "friend@example.com", "role": "viewer"})
    assert r.status_code == 201, r.text
    token = await db.create_auth_token(owner.user.id, db.PASSWORD_RESET)
    r = await call({}, "POST", "/api/auth/password/reset", json={"token": token, "password": PASSWORD + "x1"})
    assert r.status_code == 200, r.text
    assert await db.list_pending_invites(org["id"]) == []
    assert len(sent) == 1 and sent[0][0] == "owner@example.com" and "- developer (Acme)" in sent[0][1]
