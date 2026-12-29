"""Forgotten passwords, password changes and email verification."""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, BackgroundTasks, Depends, Request, status
from pydantic import BaseModel, Field

from app import db
from app.api.auth_common import (
    checked_credentials,
    hash_password_async,
    require_fresh_proof,
    too_many,
)
from app.api.errors import api_error
from app.auth import AuthContext, client_ip, reject_foreign_origin, require_session
from app.security import InvalidEmailError, normalize_email
from app.services import email as mail

router = APIRouter()

RESET_REQUEST_WINDOW = timedelta(hours=1)
MAX_RESET_EMAILS_PER_ACCOUNT = 3
MAX_RESET_REQUESTS_PER_IP = 20
MAX_VERIFICATION_EMAILS = 3

_INVALID_LINK = "This link is invalid or has expired. Ask for a new one."


class ForgotPasswordRequest(BaseModel):
    email: str = Field(..., max_length=320)


class ResetPasswordRequest(BaseModel):
    token: str = Field(..., min_length=1, max_length=200)
    password: str = Field(..., max_length=1024)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(default="", max_length=1024)
    new_password: str = Field(..., max_length=1024)


class VerifyEmailRequest(BaseModel):
    token: str = Field(..., min_length=1, max_length=200)


async def _send_reset(user_id: str, email: str) -> None:
    """After the reply: making the link takes time too, which would show that the account exists."""
    await mail.send_password_reset(email, await db.create_auth_token(user_id, db.PASSWORD_RESET))


@router.post("/api/auth/password/forgot")
async def forgot_password(
    body: ForgotPasswordRequest, request: Request, background: BackgroundTasks
) -> dict[str, object]:
    """Email a reset link if the account exists. The answer is the same either way, and the
    email is sent after the response, so neither the reply nor its timing reveals accounts."""
    reject_foreign_origin(request)
    reply = {"ok": True, "email_enabled": mail.email_enabled()}
    ip = client_ip(request)
    try:
        email = normalize_email(body.email)
    except InvalidEmailError:
        return reply
    async with db.named_lock(f"reset-ip:{ip}"):   # not inside the lock below: each one holds a database connection
        limited = bool(ip) and await db.count_recent_events("password_reset_asked", ip_address=ip,
                                                            within=RESET_REQUEST_WINDOW) >= MAX_RESET_REQUESTS_PER_IP
        if not limited:
            await db.record_auth_event("password_reset_asked", True, email=email, ip_address=ip)
    if limited:
        raise await too_many(RESET_REQUEST_WINDOW, "Too many reset requests from this network. Try again later.",
                             event="password_reset_request_limited", email=email, request=request)
    user = await db.get_user_by_email(email)
    async with db.named_lock(f"reset:{email}"):   # requests sent at once are counted one by one
        sent_recently = await db.count_recent_events("password_reset_request", success=True, email=email,
                                                     within=RESET_REQUEST_WINDOW)
        will_send = bool(user and user.is_active and mail.email_enabled()
                         and sent_recently < MAX_RESET_EMAILS_PER_ACCOUNT)
        await db.record_auth_event("password_reset_request", will_send, user_id=user.id if user else None,
                                   email=email, ip_address=ip, user_agent=request.headers.get("user-agent"))
    if will_send:
        background.add_task(_send_reset, user.id, email)
    return reply


@router.post("/api/auth/password/reset")
async def reset_password(body: ResetPasswordRequest, request: Request, background: BackgroundTasks) -> dict[str, object]:
    """Set a new password from an emailed link. Signs the account out everywhere."""
    reject_foreign_origin(request)
    user_id = await db.peek_auth_token(body.token, db.PASSWORD_RESET)
    user = await db.get_user(user_id) if user_id else None
    if user is None or not user.is_active:
        raise api_error(status.HTTP_400_BAD_REQUEST, _INVALID_LINK, "INVALID_TOKEN")
    checked_credentials(user.email, body.password)  # a weak password doesn't use up the link
    if await db.consume_auth_token(body.token, db.PASSWORD_RESET) != user.id:
        raise api_error(status.HTTP_400_BAD_REQUEST, _INVALID_LINK, "INVALID_TOKEN")
    revoked = await db.set_password(user.id, await hash_password_async(body.password)) or 0
    unlinked = 0
    if not user.email_verified:
        # Until now nobody had shown that this address is theirs, so someone else may have made the account and
        # linked their own GitHub account to it. The owner of the inbox takes over: other ways in are removed.
        for identity in await db.list_identities(user.id):
            unlinked += int(await db.unlink_identity(user.id, identity.provider))
        await db.mark_email_verified(user.id)  # the link reached their inbox
        revoked += await db.revoke_user_sessions(user.id)   # one may have been opened through a removed sign-in
    # A reset can follow a stolen session. Invitations are easy to send again; API keys may run a pipeline, so the owner
    # is told about them instead.
    invites = await db.revoke_invites_by(user.id)
    keys = await db.active_keys_made_by(user.id)
    await db.record_auth_event("password_reset", True, user_id=user.id, email=user.email, ip_address=client_ip(request),
                               detail=f"sessions_revoked={revoked} identities_unlinked={unlinked} invites_revoked={invites} "
                                      f"active_api_keys={len(keys)}")
    notice = "The password was reset and every browser was signed out."
    if keys:
        notice += (" These API keys made by your account still work. Revoke any you don't recognize:\n"
                   + "\n".join(f"- {' '.join(name.split())} ({org})" for name, org in keys[:20])
                   + (f"\n- and {len(keys) - 20} more" if len(keys) > 20 else ""))
    background.add_task(mail.send_security_notice, user.email, notice)
    return {"ok": True}


@router.post("/api/auth/password/change")
async def change_password(
    body: ChangePasswordRequest, request: Request, background: BackgroundTasks,
    ctx: AuthContext = Depends(require_session)
) -> dict[str, object]:
    """Change your password (needs the current one). Your other browsers are signed out."""
    user = await db.get_user(ctx.user_id)
    if user is None:
        raise api_error(status.HTTP_401_UNAUTHORIZED, "Your session has expired. Please sign in again.",
                        "SESSION_EXPIRED")
    await require_fresh_proof(request, user, ctx.session_id, body.current_password)
    checked_credentials(user.email, body.new_password)
    revoked = await db.set_password(user.id, await hash_password_async(body.new_password), old_hash=user.password_hash,
                                    keep_session_id=ctx.session_id)
    if revoked is None:   # it was reset or changed while this request ran
        raise api_error(status.HTTP_409_CONFLICT, "Your password was changed a moment ago. Sign in again.",
                        "PASSWORD_CHANGED")
    await db.record_auth_event("password_change", True, user_id=user.id, email=user.email,
                               ip_address=client_ip(request), detail=f"other_sessions_revoked={revoked}")
    background.add_task(mail.send_security_notice, user.email,
                        "The password was changed." if user.has_password else "A password was added as a way to sign in.")
    return {"ok": True, "other_sessions_revoked": revoked}


@router.post("/api/auth/verify-email")
async def verify_email(body: VerifyEmailRequest, request: Request) -> dict[str, object]:
    """Confirm an email address from the emailed link."""
    reject_foreign_origin(request)
    user_id = await db.consume_auth_token(body.token, db.VERIFY_EMAIL)
    if user_id is None:
        raise api_error(status.HTTP_400_BAD_REQUEST, _INVALID_LINK, "INVALID_TOKEN")
    await db.mark_email_verified(user_id)
    await db.record_auth_event("email_verified", True, user_id=user_id, ip_address=client_ip(request))
    return {"ok": True}


@router.post("/api/auth/verify-email/resend")
async def resend_verification(
    request: Request, background: BackgroundTasks, ctx: AuthContext = Depends(require_session)
) -> dict[str, object]:
    """Send the confirmation email again (a few times an hour at most)."""
    user = await db.get_user(ctx.user_id)
    if user is None or user.email_verified:
        return {"sent": False, "already_verified": bool(user and user.email_verified)}
    if not mail.email_enabled():
        raise api_error(status.HTTP_409_CONFLICT, "Email isn't set up on this server. Ask an admin.",
                        "EMAIL_DISABLED")
    async with db.named_lock(f"verify:{user.email}"):
        sent = await db.count_recent_events("verify_email_sent", email=user.email, within=RESET_REQUEST_WINDOW)
        if sent >= MAX_VERIFICATION_EMAILS:
            raise await too_many(RESET_REQUEST_WINDOW, "Confirmation emails were already sent. Check your inbox.",
                                 event="verify_email_limited", email=user.email, request=request)
        await db.record_auth_event("verify_email_sent", True, user_id=user.id, email=user.email,
                                   ip_address=client_ip(request))
    background.add_task(mail.send_email_verification, user.email,
                        await db.create_auth_token(user.id, db.VERIFY_EMAIL))
    return {"sent": True, "already_verified": False}
