"""Real-time event bus. Redis pub/sub when available, in-process fan-out otherwise.

Publishers are synchronous (services, worker threads). Subscribers are async SSE streams.
"""
from __future__ import annotations

import asyncio
import json
import logging
import threading
from collections.abc import AsyncIterator
from datetime import datetime, timezone
from typing import Any

import redis.asyncio as aioredis

from app.core.cache import get_cache
from app.core.config import get_settings

log = logging.getLogger(__name__)
CHANNEL = "socassist:events"
HEARTBEAT_SECONDS = 15

_lock = threading.Lock()
_local: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue]] = []


def publish(event_type: str, data: dict[str, Any] | None = None) -> None:
    """Never raises: a broken event bus must not break ingestion or investigations."""
    payload = json.dumps({"type": event_type, "data": data or {}, "ts": datetime.now(timezone.utc).isoformat()},
                         default=str)
    client = get_cache().client
    if client is not None:
        try:
            client.publish(CHANNEL, payload)
            return
        except Exception as exc:
            log.warning("Event publish via Redis failed: %s", exc)
    with _lock:
        for loop, queue in list(_local):
            try:
                loop.call_soon_threadsafe(queue.put_nowait, payload)
            except RuntimeError:
                _local.remove((loop, queue))


async def subscribe() -> AsyncIterator[str | None]:
    """Yield JSON payloads, or None as a heartbeat tick."""
    if get_cache().client is not None:
        client = aioredis.from_url(get_settings().redis_url)
        pubsub = client.pubsub()
        await pubsub.subscribe(CHANNEL)
        try:
            while True:
                msg = await pubsub.get_message(ignore_subscribe_messages=True, timeout=HEARTBEAT_SECONDS)
                yield msg["data"].decode() if msg else None
        finally:
            await pubsub.aclose()
            await client.aclose()
    else:
        queue: asyncio.Queue = asyncio.Queue(maxsize=500)
        entry = (asyncio.get_running_loop(), queue)
        with _lock:
            _local.append(entry)
        try:
            while True:
                try:
                    yield await asyncio.wait_for(queue.get(), timeout=HEARTBEAT_SECONDS)
                except asyncio.TimeoutError:
                    yield None
        finally:
            with _lock:
                if entry in _local:
                    _local.remove(entry)
