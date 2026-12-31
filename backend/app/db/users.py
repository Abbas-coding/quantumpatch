"""Users and organization memberships."""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from datetime import datetime
from types import EllipsisType

from sqlalchemy import func, select, text, update

from app.db._util import new_id, now_iso
from app.db.orgs import DEFAULT_ORG_ID
from app.db.session import _get_sessionmaker
from app.models import (
    APIKey,
    AuthToken,
    Invite,
    Membership,
    Organization,
    SessionRow,
    User,
    UserIdentity,
)
from app.security import as_utc, normalize_email, utcnow
from app.security.permissions import ROLES, can_grant


@dataclass(frozen=True)
class UserRecord:
    id: str
    email: str
    name: str
    password_hash: str | None
    email_verified: bool
    is_active: bool
    is_instance_admin: bool
    github_login: str | None
    avatar_url: str | None
    last_login_at: datetime | None

    @property
    def has_password(self) -> bool:
        return bool(self.password_hash)


@dataclass(frozen=True)
class MembershipRecord:
    org_id: str
    org_name: str
    org_slug: str
    role: str


# First-run setup must happen exactly once. Across processes a Postgres advisory lock (this
# arbitrary key) serialises it; within one process (all SQLite has) an asyncio lock does.
_FIRST_ADMIN_LOCK_KEY = 7_301_001
_first_admin_lock = asyncio.Lock()


def _to_record(row: User) -> UserRecord:
    return UserRecord(
        id=row.id,
        email=row.email,
        name=row.name,
        password_hash=row.password_hash,
        email_verified=row.email_verified_at is not None,
        is_active=bool(row.is_active),
        is_instance_admin=bool(row.is_instance_admin),
        github_login=row.github_login,
        avatar_url=row.avatar_url,
        last_login_at=as_utc(row.last_login_at) if row.last_login_at else None,
    )


async def count_users() -> int:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        return int((await session.execute(select(func.count(User.id)))).scalar() or 0)


async def create_user(
    email: str,
    name: str = "",
    password_hash: str | None = None,
    *,
    email_verified: bool = False,
    is_instance_admin: bool = False,
    github_login: str | None = None,
    avatar_url: str | None = None,
) -> UserRecord:
    """Create a user. Raises sqlalchemy IntegrityError if the email is already registered."""
    row = User(
        id=f"usr_{new_id()}",
        email=normalize_email(email),
        name=name.strip()[:200],
        password_hash=password_hash,
        email_verified_at=utcnow() if email_verified else None,
        is_active=True,
        is_instance_admin=is_instance_admin,
        github_login=github_login,
        avatar_url=avatar_url,
        created_at=now_iso(),
    )
    _, maker = _get_sessionmaker()
    async with maker() as session:
        session.add(row)
        await session.commit()
    return _to_record(row)


def _new_user_row(email: str, name: str, password_hash: str | None, **flags) -> User:
    return User(
        id=f"usr_{new_id()}",
        email=normalize_email(email),
        name=name.strip()[:200],
        password_hash=password_hash,
        email_verified_at=utcnow() if flags.get("email_verified") else None,
        is_active=True,
        is_instance_admin=bool(flags.get("is_instance_admin")),
        created_at=now_iso(),
    )


@dataclass(frozen=True)
class NewIdentity:
    """An external sign-in to attach while creating an account (e.g. GitHub)."""

    provider: str
    provider_user_id: str
    email: str | None = None
    login: str | None = None
    avatar_url: str | None = None


def _identity_row(user_id: str, identity: NewIdentity) -> UserIdentity:
    now = utcnow()
    return UserIdentity(id=f"idn_{new_id()}", user_id=user_id, provider=identity.provider,
                        provider_user_id=identity.provider_user_id, email=identity.email, created_at=now,
                        last_used_at=now)


def _apply_identity_profile(row: User, identity: NewIdentity | None) -> None:
    if identity and identity.provider == "github":
        row.github_login = identity.login
        row.avatar_url = identity.avatar_url


def _slug_for(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:40] or "workspace"
    return f"{base}-{new_id()[:6]}"


async def create_first_admin(email: str, name: str, password_hash: str, org_name: str = "") -> UserRecord | None:
    """First-run setup: create the instance admin as owner of the default organization.

    Returns None if any user already exists, so setup can only ever happen once. The check
    and the insert run in one transaction under a lock, so two simultaneous setup requests
    cannot both succeed.
    """
    _, maker = _get_sessionmaker()
    async with _first_admin_lock, maker() as session:
        if session.get_bind().dialect.name == "postgresql":
            await session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _FIRST_ADMIN_LOCK_KEY})
        if (await session.execute(select(func.count(User.id)))).scalar():
            return None
        ts = now_iso()
        org = await session.get(Organization, DEFAULT_ORG_ID)
        if org is None:
            org = Organization(id=DEFAULT_ORG_ID, name="Default Workspace", slug="default", plan="free",
                               monthly_llm_budget_usd=5.0, created_at=ts, updated_at=ts)
            session.add(org)
        if org_name.strip():
            org.name = org_name.strip()[:200]
            org.updated_at = ts
        row = _new_user_row(email, name, password_hash, email_verified=True, is_instance_admin=True)
        session.add(row)
        await session.flush()
        session.add(Membership(id=f"mem_{new_id()}", org_id=org.id, user_id=row.id, role="owner", created_at=ts))
        await session.commit()
    return _to_record(row)


async def create_user_with_org(
    email: str,
    name: str,
    password_hash: str | None,
    org_name: str,
    *,
    identity: NewIdentity | None = None,
    email_verified: bool = False,
) -> tuple[UserRecord, str]:
    """Self-service sign-up: a new user who owns a new organization. Returns (user, org id).
    With `identity`, the external sign-in is attached in the same transaction.

    Raises sqlalchemy IntegrityError if the email (or identity) is already registered.
    """
    ts = now_iso()
    org_name = org_name.strip()[:200] or "My workspace"
    org = Organization(id=f"org_{new_id()}", name=org_name, slug=_slug_for(org_name), plan="free",
                       monthly_llm_budget_usd=5.0, created_at=ts, updated_at=ts)
    row = _new_user_row(email, name, password_hash, email_verified=email_verified)
    _apply_identity_profile(row, identity)
    _, maker = _get_sessionmaker()
    async with maker() as session:
        session.add_all([org, row])
        await session.flush()
        session.add(Membership(id=f"mem_{new_id()}", org_id=org.id, user_id=row.id, role="owner", created_at=ts))
        if identity is not None:
            session.add(_identity_row(row.id, identity))
        await session.commit()
    return _to_record(row), org.id


async def get_user(user_id: str) -> UserRecord | None:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        row = await session.get(User, user_id)
    return _to_record(row) if row else None


async def get_user_by_email(email: str) -> UserRecord | None:
    try:
        normalized = normalize_email(email)
    except ValueError:
        return None
    _, maker = _get_sessionmaker()
    async with maker() as session:
        row = (await session.execute(select(User).where(User.email == normalized))).scalar_one_or_none()
    return _to_record(row) if row else None


async def update_user(user_id: str, **values) -> None:
    """Update user columns, e.g. password_hash=..., is_active=False, name=..."""
    _, maker = _get_sessionmaker()
    async with maker() as session:
        await session.execute(update(User).where(User.id == user_id).values(**values))
        await session.commit()


async def set_password(user_id: str, new_hash: str, *, old_hash: str | None | EllipsisType = ...,
                       keep_session_id: str | None = None, sign_out: bool = True, **values) -> int | None:
    """Store a new password. In the same transaction: earlier emailed reset links stop working and the account is
    signed out everywhere (except `keep_session_id`). Returns how many sessions ended.

    With `old_hash`, only if that is still the stored one (None otherwise): the password that was checked a moment ago
    may have been replaced since, and a request that knew the old password must not undo a reset.
    """
    _, maker = _get_sessionmaker()
    async with maker() as session:
        # This update locks the user's row, which create_session() needs too
        stmt = update(User).where(User.id == user_id).values(password_hash=new_hash, **values)
        if old_hash is not ...:
            stmt = stmt.where(User.password_hash.is_(None) if old_hash is None else User.password_hash == old_hash)
        if (await session.execute(stmt)).rowcount != 1:
            return None
        ended = 0
        if sign_out:
            now = utcnow()
            await session.execute(update(AuthToken).where(
                AuthToken.user_id == user_id, AuthToken.purpose == "password_reset", AuthToken.used_at.is_(None),
            ).values(used_at=now))
            sessions = update(SessionRow).where(SessionRow.user_id == user_id, SessionRow.revoked_at.is_(None))
            if keep_session_id is not None:
                sessions = sessions.where(SessionRow.id != keep_session_id)
            ended = (await session.execute(sessions.values(revoked_at=now))).rowcount
        await session.commit()
        return ended


async def mark_email_verified(user_id: str) -> None:
    await update_user(user_id, email_verified_at=utcnow())


async def record_login(user_id: str) -> None:
    await update_user(user_id, last_login_at=utcnow())


# --------------------------------------------------------------------------- memberships


async def count_owned_orgs(user_id: str) -> int:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        return int(await session.scalar(select(func.count()).select_from(Membership).where(
            Membership.user_id == user_id, Membership.role == "owner")) or 0)


async def add_membership(org_id: str, user_id: str, role: str) -> None:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        session.add(Membership(id=f"mem_{new_id()}", org_id=org_id, user_id=user_id, role=role, created_at=now_iso()))
        await session.commit()


async def get_membership(org_id: str, user_id: str) -> MembershipRecord | None:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        row = (
            await session.execute(
                select(Membership, Organization)
                .join(Organization, Organization.id == Membership.org_id)
                .where(Membership.org_id == org_id, Membership.user_id == user_id)
            )
        ).first()
    if row is None:
        return None
    membership, org = row
    return MembershipRecord(org_id=org.id, org_name=org.name, org_slug=org.slug, role=membership.role)


async def list_memberships(user_id: str) -> list[MembershipRecord]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        rows = (
            await session.execute(
                select(Membership, Organization)
                .join(Organization, Organization.id == Membership.org_id)
                .where(Membership.user_id == user_id)
                .order_by(Organization.name)
            )
        ).all()
    return [MembershipRecord(org_id=o.id, org_name=o.name, org_slug=o.slug, role=m.role) for m, o in rows]


# --------------------------------------------------------------------------- members of an organization


@dataclass(frozen=True)
class MemberRecord:
    user_id: str
    email: str
    name: str
    role: str
    is_active: bool
    avatar_url: str | None
    joined_at: str


async def list_members(org_id: str) -> list[MemberRecord]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        rows = (
            await session.execute(
                select(Membership, User)
                .join(User, User.id == Membership.user_id)
                .where(Membership.org_id == org_id)
                .order_by(User.email)
            )
        ).all()
    return [MemberRecord(user_id=u.id, email=u.email, name=u.name, role=m.role, is_active=bool(u.is_active),
                         avatar_url=u.avatar_url, joined_at=m.created_at) for m, u in rows]


# Serialises role changes within one process (SQLite); Postgres also row-locks the org's memberships.
_membership_lock = asyncio.Lock()


async def change_membership(org_id: str, user_id: str, new_role: str | None, *, actor_role: str | None = None) -> str:
    """Set a member's role, or remove them (new_role=None).

    Returns "ok", "not_found", "last_owner" (refused: the organization would have no owner), or "role_too_high"
    (`actor_role` can't manage the member's role as it is now). In the same transaction, the API keys and pending
    invitations the person made are revoked: all of them on removal, those above the new role on a demotion.
    The owner check and the change happen in one transaction with the org's memberships locked,
    so two owners demoting each other at the same moment cannot leave it ownerless.
    """
    _, maker = _get_sessionmaker()
    async with _membership_lock, maker() as session:
        members = (
            await session.execute(select(Membership).where(Membership.org_id == org_id).with_for_update())
        ).scalars().all()
        target = next((m for m in members if m.user_id == user_id), None)
        if target is None:
            return "not_found"
        if actor_role is not None and not can_grant(actor_role, target.role):
            return "role_too_high"
        owners = sum(1 for m in members if m.role == "owner")
        if target.role == "owner" and new_role != "owner" and owners <= 1:
            return "last_owner"
        if new_role is None:
            await session.delete(target)
        else:
            target.role = new_role
        too_high = [r for r in ROLES if new_role is None or not can_grant(new_role, r)]
        await session.execute(update(APIKey).where(
            APIKey.org_id == org_id, APIKey.created_by_user_id == user_id, APIKey.revoked_at.is_(None),
            APIKey.role.in_(too_high)).values(revoked_at=now_iso()))
        await session.execute(update(Invite).where(
            Invite.org_id == org_id, Invite.invited_by_user_id == user_id, Invite.accepted_at.is_(None),
            Invite.revoked_at.is_(None), Invite.role.in_(too_high)).values(revoked_at=utcnow()))
        # Another open invitation for the same person would undo this
        email = await session.scalar(select(User.email).where(User.id == user_id))
        await session.execute(update(Invite).where(
            Invite.org_id == org_id, Invite.email == email, Invite.accepted_at.is_(None), Invite.revoked_at.is_(None),
        ).values(revoked_at=utcnow()))
        await session.commit()
    return "ok"
