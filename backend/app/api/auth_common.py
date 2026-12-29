"""Helpers shared by the sign-in, password and invitation endpoints."""

from __future__ import annotations

import asyncio
from datetime import timedelta

from fastapi import Request, Response, status

from app import db
from app.api.errors import api_error
from app.auth import SESSION_COOKIE, client_ip, set_session_cookies
from app.security import (
    InvalidEmailError,
    PasswordPolicyError,
    hash_password,
    normalize_email,
    utcnow,
    validate_password,
    verify_password,
    verify_password_against_nothing,
)

# Each Argon2id hash takes ~64 MiB and real CPU time: run them off the event loop, a few at a time.
_HASH_SLOTS = asyncio.Semaphore(4)


async def hash_password_async(password: str) -> str:
    async with _HASH_SLOTS:
        return await asyncio.to_thread(hash_password, password)


async def verify_password_async(password_hash: str | None, password: str) -> bool:
    async with _HASH_SLOTS:
        if password_hash is None:
            await asyncio.to_thread(verify_password_against_nothing, password)  # same timing as a real check
            return False
        return await asyncio.to_thread(verify_password, password_hash, password)


def user_json(user: db.UserRecord) -> dict[str, object]:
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


def orgs_json(memberships: list[db.MembershipRecord]) -> list[dict[str, object]]:
    return [{"id": m.org_id, "name": m.org_name, "slug": m.org_slug, "role": m.role} for m in memberships]


def checked_credentials(email: str, password: str) -> str:
    """Validate a new account's email and password; returns the normalised email."""
    try:
        normalized = normalize_email(email)
        validate_password(password, normalized)
    except (InvalidEmailError, PasswordPolicyError) as exc:
        code = "INVALID_EMAIL" if isinstance(exc, InvalidEmailError) else "WEAK_PASSWORD"
        raise api_error(status.HTTP_400_BAD_REQUEST, str(exc), code) from exc
    return normalized


async def start_session(
    request: Request, response: Response, user: db.UserRecord, *, preferred_org_id: str | None = None,
    password_hash: str | None = None,
) -> dict[str, object]:
    """Sign `user` in: replace any session this browser had, set cookies, describe the result. After a sign-in with
    a password, `password_hash` is the hash it matched: refused if the password was changed meanwhile."""
    if old_token := request.cookies.get(SESSION_COOKIE):
        if old := await db.get_session_by_token(old_token):
            await db.revoke_session(old.id)  # never reuse a session across sign-ins
    memberships = await db.list_memberships(user.id)
    active_org_id = memberships[0].org_id if memberships else None
    if preferred_org_id and any(m.org_id == preferred_org_id for m in memberships):
        active_org_id = preferred_org_id
    started = await db.create_session(
        user.id, active_org_id, ip_address=client_ip(request), user_agent=request.headers.get("user-agent"),
        password_hash=password_hash,
    )
    if started is None:
        raise api_error(status.HTTP_401_UNAUTHORIZED, "Incorrect email or password.", "INVALID_CREDENTIALS")
    token, session = started
    await db.record_login(user.id)
    csrf = set_session_cookies(response, token, session.id)
    return {
        "user": user_json(user),
        "organizations": orgs_json(memberships),
        "active_org_id": active_org_id,
        "csrf_token": csrf,
    }


PASSWORD_CHECK_WINDOW = timedelta(minutes=15)
MAX_PASSWORD_CHECK_FAILURES = 5
RECENT_SIGN_IN = timedelta(minutes=15)


async def require_fresh_proof(request: Request, user: db.UserRecord, session_id: str | None, password: str) -> None:
    """Before a sign-in method is added or replaced: a session alone isn't enough, or someone who gets hold of one for
    a minute could keep the account. The current password, or for an account without one a recent sign-in."""
    if not user.has_password:
        started = next((s.created_at for s in await db.list_user_sessions(user.id) if s.id == session_id), None)
        if started is None or utcnow() - started > RECENT_SIGN_IN:
            raise api_error(status.HTTP_403_FORBIDDEN, "To protect your account, sign out, sign in again, and do this "
                            "within 15 minutes.", "SIGN_IN_AGAIN")
        return
    async with db.named_lock(f"password:{user.id}"):   # guesses sent at once are counted one by one
        if await db.count_recent_events("password_change", success=False, email=user.email,
                                        within=PASSWORD_CHECK_WINDOW) >= MAX_PASSWORD_CHECK_FAILURES:
            raise await too_many(PASSWORD_CHECK_WINDOW, "Too many wrong passwords. Try again in 15 minutes.",
                                 event="password_change_locked", email=user.email, request=request)
        if await verify_password_async(user.password_hash, password):
            return
        await db.record_auth_event("password_change", False, user_id=user.id, email=user.email,
                                   ip_address=client_ip(request), detail="wrong_current_password")
    raise api_error(status.HTTP_400_BAD_REQUEST, "Your current password is incorrect.", "WRONG_PASSWORD")


async def too_many(retry_after: timedelta, detail: str, *, event: str, email: str | None, request: Request):
    """Record the refused attempt and build a 429 with Retry-After."""
    await db.record_auth_event(event, False, email=email, ip_address=client_ip(request),
                               user_agent=request.headers.get("user-agent"), detail="rate_limited")
    exc = api_error(status.HTTP_429_TOO_MANY_REQUESTS, detail, "TOO_MANY_ATTEMPTS")
    exc.headers = {"Retry-After": str(int(retry_after.total_seconds()))}
    return exc
