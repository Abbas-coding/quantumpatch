"""Multi-tenant authentication & RBAC dependencies for QuantumPatch."""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException, Request, status

from app.db import DEFAULT_ORG_ID, authenticate_api_key, ensure_default_org, get_org


@dataclass(frozen=True)
class AuthContext:
    org_id: str
    role: str
    scopes: list[str]
    plan: str
    auth_method: str
    actor_id: str


def _jwt_secret() -> str:
    return os.getenv("AUTH_JWT_SECRET", "quantumpatch-dev-secret-change-in-production-32b")


def is_auth_required() -> bool:
    return os.getenv("AUTH_REQUIRED", "false").strip().lower() in ("1", "true", "yes")


def _auth_error(status_code: int, detail: str, code: str) -> HTTPException:
    return HTTPException(status_code=status_code, detail={"detail": detail, "code": code})


def mint_session_jwt(
    org_id: str,
    role: str = "admin",
    scopes: list[str] | None = None,
    plan: str = "free",
    actor_id: str = "session",
    expires_minutes: int = 120,
) -> str:
    """Create a signed HS256 JWT for API/session tests and internal service calls."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": actor_id,
        "org_id": org_id,
        "role": role,
        "scopes": scopes or ["*"],
        "plan": plan,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=expires_minutes)).timestamp()),
    }
    return jwt.encode(payload, _jwt_secret(), algorithm="HS256")


def _extract_bearer_or_api_key(request: Request) -> tuple[str | None, str | None]:
    api_key = request.headers.get("x-api-key")
    if api_key and api_key.strip():
        return api_key.strip(), None
    auth_header = request.headers.get("authorization")
    if auth_header and auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        if token.startswith("qp_"):
            return token, None
        return None, token
    # Browser EventSource cannot send custom HTTP headers; accept query auth ONLY on /stream
    if request.url.path.endswith("/stream"):
        q_token = (request.query_params.get("api_key") or request.query_params.get("token") or "").strip()
        if q_token:
            if q_token.startswith("qp_"):
                return q_token, None
            return None, q_token
    return None, None


async def get_auth_context(request: Request) -> AuthContext:
    """Resolve organization and role context from API key, JWT, or local default org."""
    raw_key, bearer_jwt = _extract_bearer_or_api_key(request)

    if raw_key:
        info = await authenticate_api_key(raw_key)
        if not info:
            raise _auth_error(status.HTTP_401_UNAUTHORIZED, "Invalid or revoked API key", "INVALID_API_KEY")
        return AuthContext(
            org_id=str(info["org_id"]),
            role=str(info["role"]),
            scopes=list(info["scopes"] or ["*"]),
            plan=str(info.get("plan") or "free"),
            auth_method="api_key",
            actor_id=str(info["key_id"]),
        )

    if bearer_jwt:
        try:
            claims = jwt.decode(bearer_jwt, _jwt_secret(), algorithms=["HS256"])
        except jwt.PyJWTError as exc:
            raise _auth_error(status.HTTP_401_UNAUTHORIZED, f"Invalid bearer token: {exc}", "INVALID_TOKEN") from exc
        org_id = str(claims.get("org_id") or "")
        if not org_id:
            raise _auth_error(status.HTTP_401_UNAUTHORIZED, "Token missing org_id claim", "INVALID_TOKEN")
        org = await get_org(org_id)
        plan = str(org["plan"]) if org else str(claims.get("plan") or "free")
        return AuthContext(
            org_id=org_id,
            role=str(claims.get("role") or "viewer"),
            scopes=list(claims.get("scopes") or ["read"]),
            plan=plan,
            auth_method="jwt",
            actor_id=str(claims.get("sub") or "jwt_user"),
        )

    if is_auth_required():
        raise _auth_error(
            status.HTTP_401_UNAUTHORIZED,
            "Authentication required. Provide X-API-Key or Authorization Bearer token.",
            "UNAUTHORIZED",
        )

    default_org = await ensure_default_org()
    return AuthContext(
        org_id=default_org.id or DEFAULT_ORG_ID,
        role="admin",
        scopes=["*"],
        plan=default_org.plan,
        auth_method="anonymous",
        actor_id="anonymous",
    )


def require_role(*allowed_roles: str):
    """Enforce RBAC role membership for mutating or administrative endpoints."""

    async def _dependency(ctx: AuthContext = Depends(get_auth_context)) -> AuthContext:
        if ctx.role not in allowed_roles:
            raise _auth_error(
                status.HTTP_403_FORBIDDEN,
                f"Role '{ctx.role}' lacks permission for this action (requires one of: {', '.join(allowed_roles)})",
                "FORBIDDEN_ROLE",
            )
        return ctx

    return _dependency
