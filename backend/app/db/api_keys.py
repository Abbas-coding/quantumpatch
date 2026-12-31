"""Organization API keys (hashed at rest)."""

from __future__ import annotations

import json
import secrets
from datetime import datetime
from typing import Any

from sqlalchemy import select, update

from app.db._util import _hash_api_key, _load, new_id, now_iso
from app.db.session import _get_sessionmaker
from app.models import (
    APIKey,
    Organization,
)
from app.security import as_utc, utcnow


async def create_api_key(
    org_id: str,
    name: str,
    role: str = "developer",
    scopes: list[str] | None = None,
    created_by_user_id: str | None = None,
    expires_at: datetime | None = None,
    created_by_key_id: str | None = None,
) -> dict[str, Any] | None:
    """Make a key. None if `created_by_key_id`, the key that asks for it, was revoked meanwhile."""
    raw_token = f"qp_{secrets.token_urlsafe(24)}"
    key_id = f"key_{new_id()}"
    ts = now_iso()
    row = APIKey(
        id=key_id,
        org_id=org_id,
        name=name.strip(),
        key_prefix=raw_token[:12],
        key_hash=_hash_api_key(raw_token),
        role=role,
        scopes_json=json.dumps(scopes or ["*"]),
        created_at=ts,
        created_by_user_id=created_by_user_id,
        created_by_key_id=created_by_key_id,
        expires_at=expires_at,
    )
    _, maker = _get_sessionmaker()
    async with maker() as session:
        if created_by_key_id is not None:
            # Locks that key's row until this one is stored, so revoking it finds this one
            alive = await session.execute(update(APIKey).where(
                APIKey.id == created_by_key_id, APIKey.org_id == org_id, APIKey.revoked_at.is_(None),
            ).values(last_used_at=ts))
            if alive.rowcount != 1:
                return None
        session.add(row)
        await session.commit()
    return {
        "id": key_id,
        "org_id": org_id,
        "name": row.name,
        "key_prefix": row.key_prefix,
        "role": row.role,
        "scopes": scopes or ["*"],
        "token": raw_token,
        "created_at": ts,
        "created_by_user_id": created_by_user_id,
        "expires_at": expires_at.isoformat() if expires_at else None,
    }


async def authenticate_api_key(raw_token: str) -> dict[str, Any] | None:
    token_hash = _hash_api_key(raw_token.strip())
    _, maker = _get_sessionmaker()
    async with maker() as session:
        stmt = select(APIKey).where(APIKey.key_hash == token_hash)
        res = await session.execute(stmt)
        key = res.scalar_one_or_none()
        if key is None or key.revoked_at is not None:
            return None
        if key.expires_at is not None and as_utc(key.expires_at) <= utcnow():
            return None
        org = await session.get(Organization, key.org_id)
        key.last_used_at = now_iso()
        await session.commit()
        return {
            "key_id": key.id,
            "created_by_user_id": key.created_by_user_id,
            "org_id": key.org_id,
            "role": key.role,
            "scopes": _load(key.scopes_json, ["*"]),
            "plan": org.plan if org else "free",
        }


async def list_api_keys(org_id: str) -> list[dict[str, Any]]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(APIKey).where(APIKey.org_id == org_id).order_by(APIKey.created_at.desc())
        )
        rows = res.scalars().all()
    return [
        {
            "id": r.id,
            "org_id": r.org_id,
            "name": r.name,
            "key_prefix": r.key_prefix,
            "role": r.role,
            "scopes": _load(r.scopes_json, ["*"]),
            "last_used_at": r.last_used_at,
            "revoked_at": r.revoked_at,
            "created_at": r.created_at,
            "created_by_user_id": r.created_by_user_id,
            "created_by_key_id": r.created_by_key_id,
            "expires_at": as_utc(r.expires_at).isoformat() if r.expires_at else None,
        }
        for r in rows
    ]


async def get_api_key_role(org_id: str, key_id: str) -> str | None:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        return await session.scalar(select(APIKey.role).where(APIKey.org_id == org_id, APIKey.id == key_id))


async def active_keys_made_by(user_id: str) -> list[tuple[str, str]]:
    """(name, organization) of the keys this person made that still work."""
    _, maker = _get_sessionmaker()
    async with maker() as session:
        rows = (await session.execute(
            select(APIKey.name, Organization.name, APIKey.expires_at).join(Organization, Organization.id == APIKey.org_id)
            .where(APIKey.created_by_user_id == user_id, APIKey.revoked_at.is_(None)).order_by(APIKey.created_at.desc())
        )).all()
    return [(name, org) for name, org, ends in rows if ends is None or as_utc(ends) > utcnow()]


async def revoke_api_key(org_id: str, key_id: str) -> int:
    """Revoke a key and every key made with it, directly or not. Returns how many were still active, plus one for a key
    that was already revoked; 0 if there is no such key."""
    _, maker = _get_sessionmaker()
    async with maker() as session:
        if await session.scalar(select(APIKey.id).where(APIKey.org_id == org_id, APIKey.id == key_id)) is None:
            return 0
        now, level, seen, revoked = now_iso(), {key_id}, {key_id}, 0
        while level:
            revoked += (await session.execute(update(APIKey).where(
                APIKey.org_id == org_id, APIKey.id.in_(level), APIKey.revoked_at.is_(None),
            ).values(revoked_at=now))).rowcount
            level = set(await session.scalars(select(APIKey.id).where(
                APIKey.org_id == org_id, APIKey.created_by_key_id.in_(level)))) - seen
            seen |= level
        await session.commit()
        return max(revoked, 1)
