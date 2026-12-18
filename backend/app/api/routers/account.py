"""The signed-in user's own account: where they are signed in."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Response, status

from app import db
from app.api.errors import api_error
from app.auth import AuthContext, clear_session_cookies, require_session

router = APIRouter()


@router.get("/api/account/sessions")
async def list_sessions(ctx: AuthContext = Depends(require_session)) -> list[dict[str, object]]:
    """Browsers this account is signed in on, most recently used first."""
    return [
        {
            "id": s.id,
            "current": s.id == ctx.session_id,
            "created_at": s.created_at.isoformat(),
            "last_seen_at": s.last_seen_at.isoformat(),
            "expires_at": s.expires_at.isoformat(),
            "ip_address": s.ip_address,
            "user_agent": s.user_agent,
        }
        for s in await db.list_user_sessions(ctx.user_id)
    ]


@router.delete("/api/account/sessions/{session_id}")
async def revoke_session(
    session_id: str, response: Response, ctx: AuthContext = Depends(require_session)
) -> dict[str, object]:
    """Sign out one browser. Only your own sessions can be revoked."""
    if not await db.revoke_session(session_id, user_id=ctx.user_id):
        raise api_error(status.HTTP_404_NOT_FOUND, "Session not found", "SESSION_NOT_FOUND")
    await db.record_auth_event("session_revoked", True, user_id=ctx.user_id, detail=session_id)
    if session_id == ctx.session_id:
        clear_session_cookies(response)
    return {"ok": True, "id": session_id, "current": session_id == ctx.session_id}
