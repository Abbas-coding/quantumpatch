"""Which GitHub token a QuantumPatch organization may use on one repository, for opening pull requests and for cloning
private repositories. One set of rules for both:

- with the GitHub App set up: an installation token narrowed to that repository and to the permissions asked for,
  only from an installation connected to the organization, and only while whoever connected it still owns the GitHub
  organization;
- without it: the server's GITHUB_BOT_TOKEN (a personal token), limited by QP_BOT_TOKEN_REPOS once the server has
  several organizations."""

from __future__ import annotations

import os

import httpx

from app.vcs.github_app import API, GitHubAppError, GitHubAppProvider

# What a token for cloning may do: read the files of one repository, nothing else.
CLONE_PERMISSIONS = {"contents": "read", "metadata": "read"}


class RepoAccessError(Exception):
    def __init__(self, detail: str, code: str, status_code: int = 502) -> None:
        super().__init__(detail)
        self.detail = detail
        self.code = code
        self.status_code = status_code


def bot_token() -> str | None:
    token = os.getenv("GITHUB_BOT_TOKEN", "").strip()
    return None if not token or token.startswith("your_") else token


async def check_bot_token_allowed(org_id: str | None, owner: str, repo: str) -> None:
    """GITHUB_BOT_TOKEN acts as the server owner's GitHub account, on any repository it can reach. With several
    organizations on the server, QP_BOT_TOKEN_REPOS says which may use it, and where: `slug:owner/repo` or
    `slug:owner/*`, separated by commas."""
    from app import db

    if await db.count_orgs() <= 1:
        return
    org = await db.get_org(org_id) if org_id else None
    wanted = {f"{org['slug']}:{owner}/{repo}".lower(), f"{org['slug']}:{owner}/*".lower()} if org else set()
    allowed = {part.strip().lower() for part in os.getenv("QP_BOT_TOKEN_REPOS", "").split(",")}
    if not wanted & allowed:
        raise RepoAccessError(f"This organization may not use the server's bot token on {owner}/{repo}. Whoever runs "
                              "the server can allow it (QP_BOT_TOKEN_REPOS) or set up the GitHub App.",
                              "GITHUB_REPO_NOT_ALLOWED", 403)


async def github_token(org_id: str | None, owner: str, repo: str, permissions: dict[str, str]) -> tuple[str, str]:
    """(token, mode) for `org_id` on owner/repo: mode "app" (installation token for this repository and these
    permissions only) or "token" (GITHUB_BOT_TOKEN). Raises RepoAccessError saying what is missing."""
    app = GitHubAppProvider()
    if not app.configured:
        if app.app_id or app.private_key_pem:     # half set up: never quietly act as the personal bot token
            missing = "GITHUB_APP_PRIVATE_KEY" if app.app_id else "GITHUB_APP_ID"
            raise RepoAccessError(f"The GitHub App is half configured: {missing} is not set.",
                                  "GITHUB_APP_AUTH_FAILED", 500)
        token = bot_token()
        if token is None:
            raise RepoAccessError("The server has no GitHub access set up: whoever runs it can set up the GitHub App "
                                  "(or GITHUB_BOT_TOKEN).", "GITHUB_TOKEN_MISSING", 500)
        await check_bot_token_allowed(org_id, owner, repo)
        return token, "token"
    from app import db

    try:
        inst = await app.installation_for_repo(owner, repo)
        if inst is None:
            raise RepoAccessError(f"The QuantumPatch GitHub App isn't installed on {owner}/{repo}. Install it on that "
                                  "repository, then try again.", "GITHUB_APP_NOT_INSTALLED", 409)
        linked = await db.get_installation_by_github_id(int(inst["id"]))
        if not linked or not org_id or linked["org_id"] != org_id:
            raise RepoAccessError(f"The GitHub App installation on {owner} isn't connected to this organization. "
                                  "Connect it in Settings > GitHub (an owner of that GitHub account does this).",
                                  "GITHUB_APP_NOT_LINKED", 403)
        # Ownership was proven when connecting; it can end on GitHub without us hearing about it.
        account, login = inst.get("account") or {}, linked["linked_by_login"]
        if login and account.get("type") == "Organization" \
                and not await app.is_org_owner(int(inst["id"]), str(account.get("login") or owner), login):
            raise RepoAccessError(f"{login} connected GitHub to this organization but is no longer an owner of {owner} "
                                  "there. A current owner has to connect it again in Settings > GitHub.",
                                  "GITHUB_APP_LINK_EXPIRED", 403)
        token = await app.get_installation_token(int(inst["id"]), repositories=[repo], permissions=permissions)
    except GitHubAppError as exc:
        raise RepoAccessError(str(exc), "GITHUB_APP_AUTH_FAILED", 502) from exc
    if not token:
        raise RepoAccessError("GitHub returned no installation token", "GITHUB_APP_AUTH_FAILED", 502)
    return token, "app"


def _http(**kw) -> httpx.AsyncClient:
    """HTTP client for GitHub (tests replace this)."""
    return httpx.AsyncClient(timeout=15.0, **kw)


async def is_private_repo(token: str, owner: str, repo: str) -> bool | None:
    """GitHub's answer to "is owner/repo private?", asked with `token`; None when GitHub doesn't say."""
    try:
        async with _http() as client:
            resp = await client.get(f"{API}/repos/{owner}/{repo}", headers={
                "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "QuantumPatch"})
    except httpx.HTTPError:
        return None
    if resp.status_code != 200:
        return None
    private = resp.json().get("private")
    return private if isinstance(private, bool) else None


async def clone_access(scan_id: str, owner: str, repo: str) -> tuple[str | None, str | None]:
    """(token, hint) for cloning owner/repo in this scan. The token is only for private repositories (public ones are
    cloned without one, as before); the hint says what is missing if a clone without a token fails. Raises CloneError
    for a private repository the organization's plan doesn't include."""
    from quantumpatch_engine.scanner import CloneError

    from app import db
    from app.quotas import get_plan_limits

    meta = await db.get_scan_tenant_meta(scan_id)
    org_id = meta["org_id"] if meta else None
    try:
        token, _ = await github_token(org_id, owner, repo, CLONE_PERMISSIONS)
    except RepoAccessError as exc:
        return None, exc.detail
    except httpx.HTTPError as exc:   # GitHub's API unreachable: public repositories still clone without it
        return None, f"QuantumPatch couldn't reach GitHub's API ({type(exc).__name__})."
    private = await is_private_repo(token, owner, repo)
    if private is None:
        return None, f"GitHub didn't let QuantumPatch's token read {owner}/{repo}."
    if not private:
        return None, None
    org = await db.get_org(org_id) if org_id else None
    if not get_plan_limits(str(org["plan"] if org else "free"))["private_repos"]:
        raise CloneError(f"{owner}/{repo} is private, and private repositories require Pro plan or higher.",
                         "PRIVATE_REPOS_PLAN_REQUIRED")
    if meta and meta.get("repo_id"):
        await db.set_repository_private(str(meta["repo_id"]), True)
    return token, None
