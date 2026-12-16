"""Async EventBroker (SSE Pub/Sub) & JobQueue with Redis support and in-process fallback."""

from __future__ import annotations

import asyncio
import json
import os
from collections import defaultdict, deque
from typing import Any

from app.schemas import TraceEvent


def _redis_url() -> str:
    return os.getenv("REDIS_URL", "").strip()


class EventBroker:
    """In-process subscriber queues paired with optional Redis Pub/Sub cross-process fan-out."""

    def __init__(self) -> None:
        self._subscribers: dict[str, set[asyncio.Queue[TraceEvent]]] = defaultdict(set)
        self._redis_tasks: dict[str, asyncio.Task[None]] = {}
        self._local_published_ids: deque[tuple[str, int]] = deque(maxlen=512)

    def subscribe(self, scan_id: str) -> asyncio.Queue[TraceEvent]:
        queue: asyncio.Queue[TraceEvent] = asyncio.Queue(maxsize=256)
        self._subscribers[scan_id].add(queue)
        self._ensure_redis_listener(scan_id)
        return queue

    def unsubscribe(self, scan_id: str, queue: asyncio.Queue[TraceEvent]) -> None:
        listeners = self._subscribers.get(scan_id)
        if listeners:
            listeners.discard(queue)
            if not listeners:
                self._subscribers.pop(scan_id, None)
                task = self._redis_tasks.pop(scan_id, None)
                if task is not None:
                    task.cancel()

    def _ensure_redis_listener(self, scan_id: str) -> None:
        url = _redis_url()
        if not url or scan_id in self._redis_tasks:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        task = loop.create_task(self._listen_redis(scan_id, url))
        self._redis_tasks[scan_id] = task
        task.add_done_callback(lambda _t, sid=scan_id: self._redis_tasks.pop(sid, None))

    async def _listen_redis(self, scan_id: str, url: str) -> None:
        try:
            import redis.asyncio as aioredis

            client = aioredis.from_url(url, decode_responses=True)
            pubsub = client.pubsub()
            await pubsub.subscribe(f"qp:events:{scan_id}")
            try:
                async for msg in pubsub.listen():
                    if msg.get("type") != "message":
                        continue
                    raw_data = msg.get("data")
                    if not isinstance(raw_data, str):
                        continue
                    evt = TraceEvent.model_validate_json(raw_data)
                    if evt.id is not None and (scan_id, evt.id) in self._local_published_ids:
                        continue
                    self.publish_local(scan_id, evt)
            finally:
                try:
                    await pubsub.unsubscribe(f"qp:events:{scan_id}")
                    await pubsub.aclose()
                except Exception:
                    pass
                await client.aclose()
        except asyncio.CancelledError:
            raise
        except Exception:
            # Best-effort Redis listener; DB replay & /events polling remain intact
            pass

    def publish_local(self, scan_id: str, event: TraceEvent) -> None:
        for queue in list(self._subscribers.get(scan_id, ())):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                pass

    async def publish(self, scan_id: str, event: TraceEvent) -> None:
        if event.id is not None:
            self._local_published_ids.append((scan_id, event.id))
        self.publish_local(scan_id, event)
        url = _redis_url()
        if not url:
            return
        try:
            import redis.asyncio as aioredis

            client = aioredis.from_url(url, decode_responses=True)
            try:
                await client.publish(f"qp:events:{scan_id}", event.model_dump_json())
            finally:
                await client.aclose()
        except Exception:
            # Best-effort Redis publish; DB persistence + local queues already succeeded
            pass


class JobQueue:
    """Background job queue supporting Redis list push/pop when `REDIS_URL` is configured."""

    QUEUE_KEY = "qp:jobs"

    @property
    def is_redis_enabled(self) -> bool:
        return bool(_redis_url())

    async def enqueue(self, job_type: str, payload: dict[str, Any]) -> bool:
        """Push a job to Redis if `REDIS_URL` is configured; returns True if enqueued to Redis."""
        url = _redis_url()
        if not url:
            return False
        import redis.asyncio as aioredis

        client = aioredis.from_url(url, decode_responses=True)
        try:
            await client.rpush(self.QUEUE_KEY, json.dumps({"type": job_type, "payload": payload}))
            return True
        finally:
            await client.aclose()

    async def dequeue(self, timeout_s: int = 5) -> dict[str, Any] | None:
        url = _redis_url()
        if not url:
            await asyncio.sleep(timeout_s)
            return None
        import redis.asyncio as aioredis

        client = aioredis.from_url(url, decode_responses=True)
        try:
            res = await client.blpop(self.QUEUE_KEY, timeout=timeout_s)
            if not res:
                return None
            _key, raw = res
            return json.loads(raw)
        finally:
            await client.aclose()


event_broker = EventBroker()
job_queue = JobQueue()

__all__ = ["EventBroker", "JobQueue", "event_broker", "job_queue"]
