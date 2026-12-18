"""Sign-in endpoints for the web app: first-run setup, sign-up, sign-in, sign-out, who am I.

Machines (CLI, CI, MCP) keep using API keys; these endpoints manage browser sessions.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta

from fastapi import APIRouter, Depends, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError

from app import db
from app.api.errors import api_error
from app.auth import (
    SESSION_COOKIE,
    AuthContext,
    clear_session_cookies,
    client_ip,
    get_identity,
    reject_foreign_origin,
    require_session,
    set_session_cookies,
)
from app.security import (
    InvalidEmailError,
    PasswordPolicyError,
    hash_password,
    needs_rehash,
    normalize_email,
    validate_password,
    verify_password,
    verify_password_against_nothing,
)
from app.security.config import signup_mode
from app.security.csrf import csrf_token_for

router = APIRouter()

# Sign-in throttling. Failures are counted per account and per IP over a sliding window.
LOCKOUT_WINDOW = timedelta(minutes=15)
MAX_FAILURES_PER_ACCOUNT = 10
MAX_FAILURES_PER_IP = 100
SIGNUP_WINDOW = timedelta(hours=1)
MAX_SIGNUPS_PER_IP = 5

# Each Argon2id hash takes ~64 MiB and real CPU time: run them off the event loop, a few at a time.
_HASH_SLOTS = asyncio.Semaphore(4)


async def _hash(password: str) -> str:
    async with _HASH_SLOTS:
        return await asyncio.to_thread(hash_password, password)


async def _verify(password_hash: str | None, password: str) -> bool:
    async with _HASH_SLOTS:
        if password_hash is None:
            await asyncio.to_thread(verify_password_against_nothing, password)  # same timing as a real check
            return False
        return await asyncio.to_thread(verify_password, password_hash, password)


class SetupRequest(BaseModel):
    email: str = Field(..., max_length=320)
    password: str = Field(..., max_length=1024)
    name: str = Field(default="", max_length=200)
    org_name: str = Field(default="", max_length=120)


class SignupRequest(BaseModel):
    email: str = Field(..., max_length=320)
    password: str = Field(..., max_length=1024)
    name: str = Field(default="", max_length=200)
    org_name: str = Field(default="", max_length=120)


class LoginRequest(BaseModel):
    email: str = Field(..., max_length=320)
    password: str = Field(..., max_length=1024)


# --------------------------------------------------------------------------- helpers


def _user_json(user: db.UserRecord) -> dict[str, object]:
    return {
        "id": user.id,
        "email": user.email,
        "name": user.name,
        "email_verified": user.email_verified,
        "is_instance_admin": user.is_instance_admin,
        "has_password": user.has_password,
        "github_login": user.github_login,
        "avatar_url": user.avatar_url,
    }


def _orgs_json(memberships: list[db.MembershipRecord]) -> list[dict[str, object]]:
    return [{"id": m.org_id, "name": m.org_name, "slug": m.org_slug, "role": m.role} for m in memberships]


def _checked_credentials(email: str, password: str) -> str:
    """Validate a new account's email and password; returns the normalised email."""
    try:
        normalized = normalize_email(email)
        validate_password(password, normalized)
    except (InvalidEmailError, PasswordPolicyError) as exc:
        code = "INVALID_EMAIL" if isinstance(exc, InvalidEmailError) else "WEAK_PASSWORD"
        raise api_error(status.HTTP_400_BAD_REQUEST, str(exc), code) from exc
    return normalized


async def _start_session(request: Request, response: Response, user: db.UserRecord) -> dict[str, object]:
    """Sign `user` in: replace any session this browser had, set cookies, describe the result."""
    if old_token := request.cookies.get(SESSION_COOKIE):
        if old := await db.get_session_by_token(old_token):
            await db.revoke_session(old.id)  # never reuse a session across sign-ins
    memberships = await db.list_memberships(user.id)
    active_org_id = memberships[0].org_id if memberships else None
    token, session = await db.create_session(
        user.id, active_org_id, ip_address=client_ip(request), user_agent=request.headers.get("user-agent")
    )
    await db.record_login(user.id)
    csrf = set_session_cookies(response, token, session.id)
    return {
        "user": _user_json(user),
        "organizations": _orgs_json(memberships),
        "active_org_id": active_org_id,
        "csrf_token": csrf,
    }


async def _too_many(detail: str, *, event: str, email: str | None, request: Request):
    await db.record_auth_event(event, False, email=email, ip_address=client_ip(request),
                               user_agent=request.headers.get("user-agent"), detail="rate_limited")
    exc = api_error(status.HTTP_429_TOO_MANY_REQUESTS, detail, "TOO_MANY_ATTEMPTS")
    exc.headers = {"Retry-After": str(int(LOCKOUT_WINDOW.total_seconds()))}
    return exc


# --------------------------------------------------------------------------- first run


@router.get("/api/auth/setup-status")
async def setup_status() -> dict[str, object]:
    """Public: does this instance still need its first admin, and how can people sign in?"""
    return {
        "needs_setup": await db.count_users() == 0,
        "signup_mode": signup_mode(),
        "providers": {"password": True, "github": False},
    }


@router.post("/api/auth/setup", status_code=status.HTTP_201_CREATED)
async def setup(body: SetupRequest, request: Request, response: Response) -> dict[str, object]:
    """Create the first account (instance admin, owner of the default organization). Works once."""
    reject_foreign_origin(request)
    email = _checked_credentials(body.email, body.password)
    if await db.count_users() > 0:
        raise api_error(status.HTTP_409_CONFLICT, "This instance is already set up. Sign in instead.",
                        "ALREADY_SET_UP")
    user = await db.create_first_admin(email, body.name, await _hash(body.password), body.org_name)
    if user is None:  # someone else finished setup between the check and the insert
        raise api_error(status.HTTP_409_CONFLICT, "This instance is already set up. Sign in instead.",
                        "ALREADY_SET_UP")
    await db.record_auth_event("setup", True, user_id=user.id, email=email, ip_address=client_ip(request),
                               user_agent=request.headers.get("user-agent"))
    return await _start_session(request, response, user)


# --------------------------------------------------------------------------- sign up / in / out


@router.post("/api/auth/signup", status_code=status.HTTP_201_CREATED)
async def signup(body: SignupRequest, request: Request, response: Response) -> dict[str, object]:
    """Self-service sign-up (QP_SIGNUP_MODE=open): a new account that owns a new organization."""
    reject_foreign_origin(request)
    if await db.count_users() == 0:
        raise api_error(status.HTTP_409_CONFLICT, "Finish first-run setup before anyone signs up.", "SETUP_REQUIRED")
    if signup_mode() != "open":
        raise api_error(status.HTTP_403_FORBIDDEN, "Sign-up is by invitation only. Ask an admin to invite you.",
                        "SIGNUP_INVITE_ONLY")
    email = _checked_credentials(body.email, body.password)
    ip = client_ip(request)
    if ip and await db.count_recent_events("signup", ip_address=ip, within=SIGNUP_WINDOW) >= MAX_SIGNUPS_PER_IP:
        raise await _too_many("Too many sign-ups from this network. Try again later.",
                              event="signup", email=email, request=request)
    org_name = body.org_name.strip() or f"{(body.name.strip() or email.split('@')[0])}'s workspace"
    try:
        user, _org_id = await db.create_user_with_org(email, body.name, await _hash(body.password), org_name)
    except IntegrityError as exc:
        await db.record_auth_event("signup", False, email=email, ip_address=ip, detail="email_taken")
        raise api_error(status.HTTP_409_CONFLICT, "An account with this email already exists. Sign in instead.",
                        "EMAIL_TAKEN") from exc
    await db.record_auth_event("signup", True, user_id=user.id, email=email, ip_address=ip,
                               user_agent=request.headers.get("user-agent"))
    return await _start_session(request, response, user)


@router.post("/api/auth/login")
async def login(body: LoginRequest, request: Request, response: Response) -> dict[str, object]:
    """Sign in with email and password. Errors never reveal whether an account exists."""
    reject_foreign_origin(request)
    ip = client_ip(request)
    user_agent = request.headers.get("user-agent")
    try:
        email = normalize_email(body.email)
    except InvalidEmailError:
        email = body.email.strip().lower()[:320]

    if await db.count_recent_failures(email=email, within=LOCKOUT_WINDOW) >= MAX_FAILURES_PER_ACCOUNT:
        raise await _too_many("Too many failed sign-in attempts for this account. Try again in 15 minutes.",
                              event="login_locked", email=email, request=request)
    if ip and await db.count_recent_failures(ip_address=ip, within=LOCKOUT_WINDOW) >= MAX_FAILURES_PER_IP:
        raise await _too_many("Too many failed sign-in attempts from this network. Try again in 15 minutes.",
                              event="login_locked", email=email, request=request)

    user = await db.get_user_by_email(email)
    if not await _verify(user.password_hash if user else None, body.password):
        await db.record_auth_event("login", False, user_id=user.id if user else None, email=email,
                                   ip_address=ip, user_agent=user_agent,
                                   detail="bad_password" if user else "unknown_email")
        raise api_error(status.HTTP_401_UNAUTHORIZED, "Incorrect email or password.", "INVALID_CREDENTIALS")
    # From here on the password matched, so `user` exists and has a password.
    if not user.is_active:
        # Only said after the correct password, so it reveals nothing to a guesser.
        await db.record_auth_event("login", False, user_id=user.id, email=email, ip_address=ip,
                                   user_agent=user_agent, detail="inactive")
        raise api_error(status.HTTP_403_FORBIDDEN, "This account has been deactivated. Contact an admin.",
                        "ACCOUNT_DISABLED")
    if needs_rehash(user.password_hash or ""):
        await db.update_user(user.id, password_hash=await _hash(body.password))
    await db.record_auth_event("login", True, user_id=user.id, email=email, ip_address=ip, user_agent=user_agent)
    return await _start_session(request, response, user)


@router.post("/api/auth/logout")
async def logout(request: Request, response: Response) -> dict[str, object]:
    """Sign out this browser. Always succeeds and clears the cookies, even if the session had expired."""
    if token := request.cookies.get(SESSION_COOKIE):
        if session := await db.get_session_by_token(token):
            await get_identity(request)  # a live session must pass the CSRF check to be signed out
            await db.revoke_session(session.id)
            await db.record_auth_event("logout", True, user_id=session.user_id, ip_address=client_ip(request))
    clear_session_cookies(response)
    return {"ok": True}


@router.post("/api/auth/logout-all")
async def logout_all(response: Response, ctx: AuthContext = Depends(require_session)) -> dict[str, object]:
    """Sign out every browser this account is signed in on, including this one."""
    revoked = await db.revoke_user_sessions(ctx.user_id)
    await db.record_auth_event("logout_all", True, user_id=ctx.user_id, detail=f"revoked={revoked}")
    clear_session_cookies(response)
    return {"ok": True, "revoked": revoked}


@router.get("/api/auth/me")
async def me(ctx: AuthContext = Depends(get_identity)) -> dict[str, object]:
    """Who is calling. 401 means: show the sign-in page."""
    active_org = await db.get_org(ctx.org_id) if ctx.org_id else None
    active = {"id": ctx.org_id, "name": active_org["name"], "slug": active_org["slug"], "role": ctx.role} \
        if active_org else None
    if ctx.auth_method != "session" or not ctx.user_id:
        return {"auth_method": ctx.auth_method, "user": None, "organizations": [active] if active else [],
                "active_org": active, "csrf_token": None}
    user = await db.get_user(ctx.user_id)
    if user is None:  # deleted mid-request
        raise api_error(status.HTTP_401_UNAUTHORIZED, "Your session has expired. Please sign in again.",
                        "SESSION_EXPIRED")
    return {
        "auth_method": "session",
        "user": _user_json(user),
        "organizations": _orgs_json(await db.list_memberships(ctx.user_id)),
        "active_org": active,
        "csrf_token": csrf_token_for(ctx.session_id),
    }
