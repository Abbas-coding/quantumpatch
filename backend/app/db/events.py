"""Trace events: persist + publish (Emit-and-Persist), replay and live streaming."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import Any

from sqlalchemy import select

from app.db._util import _dump, _enum_value, _load, now_iso
from app.db.scans import get_scan
from app.db.session import _get_sessionmaker
from app.models import TraceEventRow
from app.queue import event_broker
from app.schemas import (
    ScanStatus,
    TraceEvent,
    TraceEventType,
)

_TERMINAL_EVENTS = {TraceEventType.SCAN_COMPLETE.value}


def _row_to_event(row: TraceEventRow) -> TraceEvent:
    return TraceEvent(
        id=row.id,
        scan_id=row.scan_id,
        event_type=TraceEventType(row.event_type),
        stage=row.stage,
        tool_name=row.tool_name,
        message=row.message,
        payload_json=_load(row.payload_json, {}),
        created_at=row.created_at,
    )


async def emit_event(
    scan_id: str,
    event_type: TraceEventType | str,
    stage: str,
    message: str,
    tool_name: str | None = None,
    payload: dict[str, Any] | None = None,
) -> TraceEvent:
    """Persist a trace event, then publish to local queues & optional Redis Pub/Sub."""
    etype = TraceEventType(_enum_value(event_type))
    payload = payload or {}
    ts = now_iso()
    row = TraceEventRow(
        scan_id=scan_id,
        event_type=etype.value,
        stage=stage,
        tool_name=tool_name,
        message=message,
        payload_json=_dump(payload) or "{}",
        created_at=ts,
    )
    _, maker = _get_sessionmaker()
    async with maker() as session:
        session.add(row)
        await session.commit()
        await session.refresh(row)

    event_obj = TraceEvent(
        id=row.id,
        scan_id=scan_id,
        event_type=etype,
        stage=stage,
        tool_name=tool_name,
        message=message,
        payload_json=payload,
        created_at=ts,
    )
    await event_broker.publish(scan_id, event_obj)
    return event_obj


async def list_trace_events(scan_id: str, after_id: int = 0) -> list[TraceEvent]:
    _, maker = _get_sessionmaker()
    async with maker() as session:
        res = await session.execute(
            select(TraceEventRow)
            .where(TraceEventRow.scan_id == scan_id, TraceEventRow.id > after_id)
            .order_by(TraceEventRow.id)
        )
        rows = res.scalars().all()
    return [_row_to_event(r) for r in rows]


def subscribe(scan_id: str) -> asyncio.Queue[TraceEvent]:
    return event_broker.subscribe(scan_id)


def unsubscribe(scan_id: str, queue: asyncio.Queue[TraceEvent]) -> None:
    event_broker.unsubscribe(scan_id, queue)


async def stream_events(
    scan_id: str,
    after_id: int = 0,
    heartbeat_s: float = 15.0,
    stop_on_complete: bool = True,
) -> AsyncIterator[TraceEvent | None]:
    queue = subscribe(scan_id)
    try:
        last_id = after_id
        saw_complete = False
        for ev in await list_trace_events(scan_id, after_id):
            last_id = ev.id or last_id
            saw_complete = saw_complete or ev.event_type.value in _TERMINAL_EVENTS
            yield ev
        if stop_on_complete and saw_complete:
            scan = await get_scan(scan_id, include_findings=False)
            if scan is None or scan.status in (ScanStatus.DONE, ScanStatus.ERROR):
                return
        while True:
            try:
                ev = await asyncio.wait_for(queue.get(), timeout=heartbeat_s)
            except asyncio.TimeoutError:
                yield None
                continue
            if ev.id is not None and ev.id <= last_id:
                continue
            last_id = ev.id or last_id
            yield ev
            if stop_on_complete and ev.event_type.value in _TERMINAL_EVENTS:
                return
    finally:
        unsubscribe(scan_id, queue)


async def sse_stream(scan_id: str, after_id: int = 0) -> AsyncIterator[str]:
    async for ev in stream_events(scan_id, after_id=after_id):
        if ev is None:
            yield ": keep-alive\n\n"
            continue
        yield f"id: {ev.id}\ndata: {ev.model_dump_json()}\n\n"
