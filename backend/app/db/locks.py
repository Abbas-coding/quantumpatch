"""Locks for "count, then insert" limits: two requests at the same moment must not both see room for one more."""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from weakref import WeakValueDictionary

from sqlalchemy import text

from app.db.session import _get_sessionmaker

_locks: WeakValueDictionary[tuple[int, str], asyncio.Lock] = WeakValueDictionary()


@asynccontextmanager
async def named_lock(name: str) -> AsyncIterator[None]:
    """One holder of `name` at a time: in this process, and on PostgreSQL in every process that uses the database."""
    key = (id(asyncio.get_running_loop()), name)
    lock = _locks.get(key)
    if lock is None:
        lock = _locks[key] = asyncio.Lock()
    async with lock:
        engine, _ = _get_sessionmaker()
        if engine.dialect.name != "postgresql":
            yield
            return
        number = int.from_bytes(hashlib.sha256(name.encode()).digest()[:8], "big", signed=True)
        async with engine.connect() as conn:   # released when this transaction ends, whatever happens
            await conn.execute(text("SELECT pg_advisory_xact_lock(:n)"), {"n": number})
            try:
                yield
            finally:
                await conn.rollback()


def org_lock(org_id: str):
    return named_lock(f"org:{org_id}")
