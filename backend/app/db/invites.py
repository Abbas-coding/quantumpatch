"""Invitations to join an organization.

The link carries a random token; only its hash is stored. An invite is pending until it is
accepted, revoked, or 7 days pass. Inviting the same email again replaces the earlier invite.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import func, select, update

from app.db._util import new_id, now_iso
from app.db.session import _get_sessionmaker
from app.db.users import (
    NewIdentity,
    UserRecord,
    _apply_identity_profile,
    _identity_row,
    _new_user_row,
)
from app.db.users import _to_record as _user_record
from app.models import Invite, Membership, Organization
from app.security import as_utc, hash_token, new_token, normalize_email, utcnow

INVITE_LIFETIME = timedelta(days=7)


@dataclass(frozen=True)
class InviteRecord:
    id: str
    org_id: str
    org_name: str
    email: str
    role: str
    invited_by_user_id: str | None
    created_at: datetime
    expires_at: datetime


def _pending(now: datetime):
    return (Invite.accepted_at.is_(None), Invite.revoked_at.is_(None), Invite.expires_at > now)


def _invite_record(row: Invite, org_name: str) -> InviteRecord:
    return InviteRecord(id=row.id, org_id=row.org_id, org_name=org_name, email=row.email, role=row.role,
                        invited_by_user_id=row.invited_by_user_id, created_at=as_utc(row.created_at),
                        expires_at=as_utc(row.expires_at))


async def count_recent_invites(org_id: str, *, within: timedelta) -> int:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        return int(await session.scalar(select(func.count()).select_from(Invite).where(
            Invite.org_id == org_id, Invite.created_at >= utcnow() - within)) or 0)


async def create_invite(org_id: str, email: str, role: str, invited_by_user_id: str | None) -> tuple[str, InviteRecord]:
    """Invite `email` with `role`. Returns (token for the link, invite). Replaces a pending invite."""
    email = normalize_email(email)
    token = new_token()
    now = utcnow()
    _, maker = _get_sessionmaker()
    async with maker() as session:
        await session.execute(
            update(Invite).where(Invite.org_id == org_id, Invite.email == email, *_pending(now)).values(revoked_at=now)
        )
        row = Invite(id=f"inv_{new_id()}", org_id=org_id, email=email, role=role, token_hash=hash_token(token),
                     invited_by_user_id=invited_by_user_id, created_at=now, expires_at=now + INVITE_LIFETIME)
        session.add(row)
        await session.commit()
        org = await session.get(Organization, org_id)
    return token, _invite_record(row, org.name if org else "")


async def list_pending_invites(org_id: str) -> list[InviteRecord]:
    now = utcnow()
    _, maker = _get_sessionmaker()
    async with maker() as session:
        rows = (
            await session.execute(
                select(Invite, Organization.name)
                .join(Organization, Organization.id == Invite.org_id)
                .where(Invite.org_id == org_id, *_pending(now))
                .order_by(Invite.created_at.desc())
            )
        ).all()
    return [_invite_record(row, name) for row, name in rows]


async def revoke_invite(org_id: str, invite_id: str) -> bool:
    now = utcnow()
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            update(Invite).where(Invite.id == invite_id, Invite.org_id == org_id, *_pending(now)).values(revoked_at=now)
        )
        await session.commit()
        return res.rowcount == 1


async def revoke_invites_by(user_id: str) -> int:
    """Withdraw every open invitation this person made, in all their organizations."""
    now = utcnow()
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(update(Invite).where(Invite.invited_by_user_id == user_id, *_pending(now))
                                    .values(revoked_at=now))
        await session.commit()
        return res.rowcount


async def get_pending_invite(token: str) -> InviteRecord | None:
    """The invite behind a link, if it can still be accepted."""
    if not token:
        return None
    _, maker = _get_sessionmaker()
    async with maker() as session:
        found = (
            await session.execute(
                select(Invite, Organization.name)
                .join(Organization, Organization.id == Invite.org_id)
                .where(Invite.token_hash == hash_token(token), *_pending(utcnow()))
            )
        ).first()
    return _invite_record(*found) if found else None


async def _close_others(session, invite: InviteRecord) -> None:
    """Another open invitation for the same person would still work after they are removed."""
    now = utcnow()
    await session.execute(update(Invite).where(Invite.org_id == invite.org_id, Invite.email == invite.email,
                                               *_pending(now)).values(revoked_at=now))


async def _claim(session, invite_id: str) -> bool:
    """Mark the invite accepted, unless someone else just did (or it expired/was revoked)."""
    now = utcnow()
    res = await session.execute(update(Invite).where(Invite.id == invite_id, *_pending(now)).values(accepted_at=now))
    return res.rowcount == 1


async def _ensure_membership(session, org_id: str, user_id: str, role: str) -> None:
    existing = (
        await session.execute(select(Membership).where(Membership.org_id == org_id, Membership.user_id == user_id))
    ).scalar_one_or_none()
    if existing is None:  # an existing member keeps their current role
        session.add(Membership(id=f"mem_{new_id()}", org_id=org_id, user_id=user_id, role=role, created_at=now_iso()))


async def accept_invite(invite: InviteRecord, user_id: str) -> bool:
    """An existing (signed-in) user accepts. False if the invite is no longer pending."""
    _, maker = _get_sessionmaker()
    async with maker() as session:
        if not await _claim(session, invite.id):
            return False
        await _ensure_membership(session, invite.org_id, user_id, invite.role)
        await _close_others(session, invite)
        await session.commit()
    return True


async def accept_invite_as_new_user(
    invite: InviteRecord, name: str, password_hash: str | None, *, identity: NewIdentity | None = None
) -> UserRecord | None:
    """Create the invited person's account and membership in one step (with `identity`, signing in
    through e.g. GitHub instead of a password). None if the invite is no longer pending. Raises
    IntegrityError if the account or identity exists (nothing is changed). The email counts as
    verified only with an `identity` (GitHub has checked the same address): the admin who invites also gets the link, so
    opening it doesn't prove that the inbox is theirs."""
    _, maker = _get_sessionmaker()
    async with maker() as session:
        if not await _claim(session, invite.id):
            return None
        row = _new_user_row(invite.email, name, password_hash, email_verified=identity is not None)
        _apply_identity_profile(row, identity)
        session.add(row)
        await session.flush()
        await _ensure_membership(session, invite.org_id, row.id, invite.role)
        await _close_others(session, invite)
        if identity is not None:
            session.add(_identity_row(row.id, identity))
        await session.commit()
    return _user_record(row)

__all__ = [
    "INVITE_LIFETIME",
    "InviteRecord",
    "accept_invite",
    "accept_invite_as_new_user",
    "create_invite",
    "get_pending_invite",
    "list_pending_invites",
    "revoke_invite",
]
