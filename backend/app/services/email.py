"""Outgoing email (optional): password resets, email verification, invitations.

Without SMTP the app still works: admins copy invite links by hand and reset passwords with
`python -m app.cli reset-password EMAIL`.

SMTP_HOST, SMTP_FROM     Both required to send email, e.g. smtp.example.com / "QuantumPatch <qp@example.com>"
SMTP_PORT                Default 587 (465 with SMTP_SECURITY=ssl)
SMTP_USERNAME, SMTP_PASSWORD
SMTP_SECURITY            starttls (default), ssl, or none (only for a local relay)
QP_PUBLIC_URL            Where links in emails point, e.g. https://qp.example.com
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import smtplib
import ssl
from email.message import EmailMessage

from app.security.config import allowed_origins

logger = logging.getLogger("quantumpatch.email")

_TIMEOUT_SECONDS = 20


def email_enabled() -> bool:
    return bool(os.getenv("SMTP_HOST", "").strip() and os.getenv("SMTP_FROM", "").strip())


def public_url() -> str:
    url = os.getenv("QP_PUBLIC_URL", "").strip().rstrip("/")
    if url:
        return url
    origins = allowed_origins()
    return origins[0] if origins else "http://localhost:3000"


def link(path: str, token: str) -> str:
    """A web-app link carrying a token after '#': browsers never send that part to any server,
    so the token stays out of access logs and Referer headers."""
    return f"{public_url()}{path}#token={token}"


def _deliver(message: EmailMessage) -> None:
    host = os.environ["SMTP_HOST"].strip()
    security = os.getenv("SMTP_SECURITY", "starttls").strip().lower()
    if security not in ("starttls", "ssl", "none"):   # a typo must not send passwords and links unencrypted
        raise ValueError(f"SMTP_SECURITY must be starttls, ssl or none, not {security!r}")
    port = int(os.getenv("SMTP_PORT", "465" if security == "ssl" else "587"))
    username = os.getenv("SMTP_USERNAME", "").strip()
    password = os.getenv("SMTP_PASSWORD", "")
    context = ssl.create_default_context()
    if security == "ssl":
        server: smtplib.SMTP = smtplib.SMTP_SSL(host, port, timeout=_TIMEOUT_SECONDS, context=context)
    else:
        server = smtplib.SMTP(host, port, timeout=_TIMEOUT_SECONDS)
    with server:
        if security == "starttls":
            server.starttls(context=context)
        if username:
            server.login(username, password)
        server.send_message(message)


async def send_email(to: str, subject: str, body: str) -> bool:
    """Send a plain-text email. Returns False (and logs why, never the body) if it could not be sent."""
    if not email_enabled():
        return False
    try:
        message = EmailMessage()  # refuses line breaks in headers, so no header injection
        message["From"] = os.environ["SMTP_FROM"].strip()
        message["To"] = to
        message["Subject"] = " ".join(subject.split())
        message.set_content(body)
        await asyncio.to_thread(_deliver, message)
        return True
    except Exception as exc:  # the caller carries on; the user can ask again
        logger.warning("Could not send %r email: %s", subject, exc.__class__.__name__)
        return False


async def send_password_reset(to: str, token: str) -> bool:
    return await send_email(to, "Reset your QuantumPatch password", (
        "Someone asked to reset the password for this QuantumPatch account.\n\n"
        f"To choose a new password, open this link within an hour:\n{link('/reset-password', token)}\n\n"
        "If this wasn't you, ignore this email: your password stays the same.\n"
    ))


async def send_security_notice(to: str, what: str) -> bool:
    """Tell the owner that the ways to sign in changed. Does nothing when email isn't set up."""
    if not email_enabled():
        return False
    return await send_email(to, "Your QuantumPatch sign-in changed", (
        f"{what}\n\nIf this was you, there is nothing to do.\n\n"
        f"If it wasn't, reset your password now: {public_url()}/forgot-password\n"
        "Then check the connected accounts and the API keys in your settings.\n"
    ))


async def send_email_verification(to: str, token: str) -> bool:
    return await send_email(to, "Confirm your email for QuantumPatch", (
        f"Confirm this email address for your QuantumPatch account:\n{link('/verify-email', token)}\n\n"
        "If you didn't create an account, ignore this email.\n"
    ))


def _name(text: str) -> str:
    """A name someone chose, for an email from this server: one short line, without anything that becomes a link."""
    text = " ".join(re.sub(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069]", " ", text).split())
    text = re.sub(r"(?i)\b(?:https?|ftp)\s*:/*|www\.", "", text)
    return re.sub(r"\.(?=\w)", ". ", text)[:80].strip()


async def send_invite(to: str, org_name: str, inviter: str, role: str, token: str) -> bool:
    org_name, inviter = _name(org_name), _name(inviter)
    return await send_email(to, f"You're invited to {org_name} on QuantumPatch", (
        f"{inviter} invited you to join {org_name} on QuantumPatch as {role}.\n\n"
        f"Accept within 7 days:\n{link('/invite', token)}\n"
    ))
