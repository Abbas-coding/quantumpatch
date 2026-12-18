"""Authentication and authorization for every API request.

Who is calling is resolved in this order:

1. API key: `X-API-Key: qp_...` or `Authorization: Bearer qp_...` (CLI, CI, MCP, scripts).
2. Session cookie `qp_session` (the web app). The role comes from the user's membership
   in the session's active organization. Writes also need a valid CSRF token and Origin.
3. Dev mode only (QP_DEV_MODE=true): anonymous admin of the default organization.
4. Otherwise: 401.

Routes declare what they need with `require_permission("scans:run")`; see
app/security/permissions.py for the role -> permission table.
"""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request, status

from app import db
from app.security.config import allowed_origins, is_dev_mode
from app.security.csrf import CSRF_HEADER, SAFE_METHODS, csrf_token_valid
from app.security.permissions import ALL_PERMISSIONS, has_permission

SESSION_COOKIE = "qp_session"
CSRF_COOKIE = "qp_csrf"


@dataclass(frozen=True)
class AuthContext:
    org_id: str
    role: str
    scopes: list[str]
    plan: str
    auth_method: str  # "session" | "api_key" | "dev"
    actor_id: str  # user id, API key id, or "anonymous"
    user_id: str | None = None
    session_id: str | None = None


def _auth_error(status_code: int, detail: str, code: str) -> HTTPException:
    return HTTPException(status_code=status_code, detail={"detail": detail, "code": code})


def _api_key_from(request: Request) -> str | None:
    api_key = (request.headers.get("x-api-key") or "").strip()
    if api_key:
        return api_key
    auth_header = request.headers.get("authorization") or ""
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        if token.startswith("qp_"):
            return token
        raise _auth_error(status.HTTP_401_UNAUTHORIZED, "Unsupported bearer token; use an API key (qp_...)",
                          "INVALID_TOKEN")
    return None


def _enforce_csrf(request: Request, session_id: str) -> None:
    """Cookie-authenticated writes must prove they come from our web app."""
    if request.method.upper() in SAFE_METHODS:
        return
    origin = (request.headers.get("origin") or "").rstrip("/")
    if origin and origin not in allowed_origins():
        raise _auth_error(status.HTTP_403_FORBIDDEN, "Request origin not allowed", "CSRF_ORIGIN_REJECTED")
    if not csrf_token_valid(session_id, request.headers.get(CSRF_HEADER)):
        raise _auth_error(status.HTTP_403_FORBIDDEN, "Missing or invalid CSRF token", "CSRF_TOKEN_INVALID")


async def _context_from_api_key(raw_key: str) -> AuthContext:
    info = await db.authenticate_api_key(raw_key)
    if not info:
        raise _auth_error(status.HTTP_401_UNAUTHORIZED, "Invalid, expired or revoked API key", "INVALID_API_KEY")
    return AuthContext(
        org_id=str(info["org_id"]),
        role=str(info["role"]),
        scopes=list(info["scopes"] or ["*"]),
        plan=str(info.get("plan") or "free"),
        auth_method="api_key",
        actor_id=str(info["key_id"]),
    )


async def _context_from_session(request: Request, token: str) -> AuthContext:
    session = await db.get_session_by_token(token)
    if session is None:
        raise _auth_error(status.HTTP_401_UNAUTHORIZED, "Your session has expired. Please sign in again.",
                          "SESSION_EXPIRED")
    _enforce_csrf(request, session.id)

    membership = await db.get_membership(session.active_org_id, session.user_id) if session.active_org_id else None
    if membership is None:
        # Active org unset, or the user was removed from it: fall back to another membership.
        memberships = await db.list_memberships(session.user_id)
        if not memberships:
            raise _auth_error(status.HTTP_403_FORBIDDEN, "You are not a member of any organization.",
                              "NO_ORGANIZATION")
        membership = memberships[0]
        await db.set_session_org(session.id, membership.org_id)

    org = await db.get_org(membership.org_id)
    return AuthContext(
        org_id=membership.org_id,
        role=membership.role,
        scopes=["*"],
        plan=str(org["plan"]) if org else "free",
        auth_method="session",
        actor_id=session.user_id,
        user_id=session.user_id,
        session_id=session.id,
    )


async def get_auth_context(request: Request) -> AuthContext:
    raw_key = _api_key_from(request)
    if raw_key:
        ctx = await _context_from_api_key(raw_key)
    elif token := request.cookies.get(SESSION_COOKIE):
        ctx = await _context_from_session(request, token)
    elif is_dev_mode():
        default_org = await db.ensure_default_org()
        ctx = AuthContext(
            org_id=default_org.id or db.DEFAULT_ORG_ID,
            role="admin",
            scopes=["*"],
            plan=default_org.plan,
            auth_method="dev",
            actor_id="anonymous",
        )
    else:
        raise _auth_error(status.HTTP_401_UNAUTHORIZED, "Sign in, or provide an API key (X-API-Key).",
                          "UNAUTHORIZED")
    request.state.auth = ctx
    return ctx


def require_permission(permission: str):
    """Route dependency: the caller's role must grant `permission`."""
    if permission not in ALL_PERMISSIONS:
        raise ValueError(f"Unknown permission: {permission}")

    async def _dependency(ctx: AuthContext = Depends(get_auth_context)) -> AuthContext:
        if not has_permission(ctx.role, permission):
            raise _auth_error(
                status.HTTP_403_FORBIDDEN,
                f"Your role ({ctx.role}) does not allow this action ({permission}).",
                "FORBIDDEN",
            )
        return ctx

    return _dependency
