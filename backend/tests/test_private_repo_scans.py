"""Scanning private repositories: the clone gets a token only for a repository GitHub says is private, only one the
scan's organization may use (the same rules as pull requests), narrowed to reading that one repository, and only on
a plan that includes private repositories. When no token can be used, a failed clone says what is missing. A fake
GitHub records every request; nothing reaches api.github.com."""

from __future__ import annotations

import importlib
import json

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from quantumpatch_engine.scanner import CloneError

from app import db

repo_access = importlib.import_module("app.vcs.repo_access")
github_app = importlib.import_module("app.vcs.github_app")
scan_graph = importlib.import_module("app.graphs.scan_graph")

APP_ID = "4242"
INSTALLATION = 77
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PEM = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                        serialization.NoEncryption()).decode()


class FakeGitHub:
    def __init__(self) -> None:
        self.installed, self.private, self.repo_status = True, True, 200
        self.calls: list[tuple[str, str, str, dict]] = []   # (method, path, bearer, json body)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path, method = request.url.path, request.method
        bearer = request.headers.get("authorization", "").removeprefix("Bearer ")
        body = json.loads(request.content) if request.content else {}
        self.calls.append((method, path, bearer, body))
        if path == "/repos/o/r/installation" or path.startswith("/app/"):
            assert jwt.decode(bearer, KEY.public_key(), algorithms=["RS256"])["iss"] == APP_ID
        if path == "/repos/o/r/installation":
            if not self.installed:
                return httpx.Response(404, json={"message": "Not Found"})
            return httpx.Response(200, json={"id": INSTALLATION, "account": {"login": "o", "type": "User"}})
        if path == f"/app/installations/{INSTALLATION}/access_tokens":
            return httpx.Response(201, json={"token": "ghs_read"})
        if (method, path) == ("GET", "/repos/o/r"):
            return httpx.Response(self.repo_status, json={"full_name": "o/r", "private": self.private})
        return httpx.Response(404, json={"message": "Not Found"})


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeGitHub:
    gh = FakeGitHub()
    transport = httpx.MockTransport(gh)
    for module in (github_app, repo_access):
        monkeypatch.setattr(module, "_http", lambda **kw: httpx.AsyncClient(transport=transport, **kw))
    monkeypatch.setenv("GITHUB_APP_ID", APP_ID)
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY", PEM.replace("\n", "\\n"))
    return gh


async def scan_in(plan: str = "pro", linked: bool = True) -> tuple[str, dict]:
    await db.init_db()
    org = await db.create_org(name="Acme", slug="acme", plan=plan)
    repo = await db.upsert_repository(org_id=org["id"], full_name="o/r", repo_url="https://github.com/o/r")
    scan_id = await db.create_scan("https://github.com/o/r", org_id=org["id"], repo_id=str(repo["id"]))
    if linked:
        await db.upsert_vcs_installation(installation_id=INSTALLATION, account_login="o", account_type="User",
                                         org_id=org["id"])
    return scan_id, org


async def test_private_repo_gets_a_read_only_token_for_itself_only(fake: FakeGitHub) -> None:
    scan_id, org = await scan_in()
    assert await repo_access.clone_access(scan_id, "o", "r") == ("ghs_read", None)
    mint = next(c for c in fake.calls if c[1].endswith("/access_tokens"))
    assert mint[3] == {"repositories": ["r"], "permissions": {"contents": "read", "metadata": "read"}}
    visibility = next(c for c in fake.calls if c[1] == "/repos/o/r")
    assert visibility[2] == "ghs_read"                     # asked with the narrowed token, not as the App
    assert (await db.list_repositories(org["id"]))[0]["is_private"] is True


async def test_public_repo_is_cloned_without_a_token(fake: FakeGitHub) -> None:
    fake.private = False
    scan_id, _ = await scan_in()
    assert await repo_access.clone_access(scan_id, "o", "r") == (None, None)


async def test_private_repo_needs_a_plan_that_includes_it(fake: FakeGitHub) -> None:
    scan_id, _ = await scan_in(plan="free")
    with pytest.raises(CloneError) as err:
        await repo_access.clone_access(scan_id, "o", "r")
    assert err.value.code == "PRIVATE_REPOS_PLAN_REQUIRED"


@pytest.mark.parametrize(("setup", "hint"), [
    ("not_installed", "isn't installed on o/r"),
    ("not_linked", "isn't connected to this organization"),
    ("other_org", "isn't connected to this organization"),
    ("hidden", "didn't let QuantumPatch's token read o/r"),
])
async def test_no_token_when_the_organization_may_not_use_one(fake: FakeGitHub, setup: str, hint: str) -> None:
    fake.installed = setup != "not_installed"
    fake.repo_status = 404 if setup == "hidden" else 200
    scan_id, _ = await scan_in(linked=setup not in ("not_linked", "other_org"))
    if setup == "other_org":
        other = await db.create_org(name="Other", slug="other", plan="pro")
        await db.upsert_vcs_installation(installation_id=INSTALLATION, account_login="o", account_type="User",
                                         org_id=other["id"])
    token, why = await repo_access.clone_access(scan_id, "o", "r")
    assert token is None and hint in why
    assert not any(c[1].endswith("/access_tokens") for c in fake.calls) or setup == "hidden"


async def test_without_the_app_the_bot_token_follows_its_allow_list(monkeypatch: pytest.MonkeyPatch,
                                                                    fake: FakeGitHub) -> None:
    monkeypatch.delenv("GITHUB_APP_ID")
    monkeypatch.delenv("GITHUB_APP_PRIVATE_KEY")
    scan_id, _ = await scan_in(linked=False)
    token, why = await repo_access.clone_access(scan_id, "o", "r")
    assert token is None and "no GitHub access set up" in why
    monkeypatch.setenv("GITHUB_BOT_TOKEN", "ghp_personal")
    await db.ensure_default_org()                          # two organizations: the allow list applies
    token, why = await repo_access.clone_access(scan_id, "o", "r")
    assert token is None and "QP_BOT_TOKEN_REPOS" in why
    monkeypatch.setenv("QP_BOT_TOKEN_REPOS", "acme:o/*")
    assert await repo_access.clone_access(scan_id, "o", "r") == ("ghp_personal", None)


async def test_github_api_down_still_lets_public_clones_through(monkeypatch: pytest.MonkeyPatch,
                                                                fake: FakeGitHub) -> None:
    def down(**kw):
        def fail(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("down", request=request)
        return httpx.AsyncClient(transport=httpx.MockTransport(fail), **kw)
    monkeypatch.setattr(github_app, "_http", down)
    scan_id, _ = await scan_in()
    token, why = await repo_access.clone_access(scan_id, "o", "r")
    assert token is None and "couldn't reach GitHub's API" in why


async def test_recon_passes_the_token_to_the_clone_and_never_shows_it(monkeypatch: pytest.MonkeyPatch,
                                                                     fake: FakeGitHub, tmp_path) -> None:
    scan_id, _ = await scan_in()
    seen: list[str | None] = []

    async def clone(url: str, sid: str, token: str | None = None, commit: str | None = None):
        seen.append(token)
        return tmp_path
    monkeypatch.setattr(scan_graph, "clone_repo", clone)
    await scan_graph.recon_node({"scan_id": scan_id, "repo_url": "https://github.com/o/r"})
    assert seen == ["ghs_read"]
    events = json.dumps([e.model_dump() for e in await db.list_trace_events(scan_id)], default=str)
    stored = (await db.get_scan(scan_id)).model_dump_json()
    assert "is private" in events and "ghs_read" not in events + stored


async def test_a_failed_clone_without_a_token_says_what_is_missing(monkeypatch: pytest.MonkeyPatch,
                                                                  fake: FakeGitHub) -> None:
    fake.installed = False
    scan_id, _ = await scan_in()

    async def clone(url: str, sid: str, token: str | None = None, commit: str | None = None):
        raise CloneError("git clone failed: fatal: could not read Username", "CLONE_FAILED")
    monkeypatch.setattr(scan_graph, "clone_repo", clone)
    with pytest.raises(CloneError) as err:
        await scan_graph.recon_node({"scan_id": scan_id, "repo_url": "https://github.com/o/r"})
    assert "If the repository is private: The QuantumPatch GitHub App isn't installed on o/r" in err.value.detail
