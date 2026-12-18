"""Users and organization memberships."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, select, update

from app.db._util import new_id, now_iso
from app.db.session import _get_sessionmaker
from app.models import Membership, Organization, User
from app.security import as_utc, normalize_email, utcnow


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


async def mark_email_verified(user_id: str) -> None:
    await update_user(user_id, email_verified_at=utcnow())


async def record_login(user_id: str) -> None:
    await update_user(user_id, last_login_at=utcnow())


# --------------------------------------------------------------------------- memberships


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
