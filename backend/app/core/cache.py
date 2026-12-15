"""Redis cache with a transparent in-memory fallback when Redis is unreachable."""
from __future__ import annotations

import json
import time
from typing import Any

import redis

from app.core.config import get_settings


class Cache:
    def __init__(self) -> None:
        self._client: redis.Redis | None = None
        self._memory: dict[str, tuple[float, str]] = {}
        try:
            client = redis.Redis.from_url(
                get_settings().redis_url, socket_timeout=2, socket_connect_timeout=2
            )
            client.ping()
            self._client = client
        except Exception:
            self._client = None

    @property
    def client(self) -> redis.Redis | None:
        return self._client

    def status(self) -> dict:
        if not self._client:
            return {"status": "unavailable", "backend": "in-memory fallback"}
        try:
            self._client.ping()
            return {"status": "connected", "backend": "redis"}
        except Exception as exc:
            return {"status": "error", "backend": "redis", "error": str(exc)[:200]}

    def get(self, key: str) -> Any | None:
        raw: str | bytes | None = None
        if self._client:
            try:
                raw = self._client.get(key)
            except Exception:
                raw = None
        else:
            item = self._memory.get(key)
            raw = item[1] if item and item[0] > time.time() else None
        return json.loads(raw) if raw else None

    def set(self, key: str, value: Any, ttl: int = 3600) -> None:
        raw = json.dumps(value, default=str)
        if self._client:
            try:
                self._client.setex(key, ttl, raw)
                return
            except Exception:
                pass
        self._memory[key] = (time.time() + ttl, raw)

    def delete(self, key: str) -> None:
        if self._client:
            try:
                self._client.delete(key)
            except Exception:
                pass
        self._memory.pop(key, None)


_cache: Cache | None = None


def get_cache() -> Cache:
    global _cache
    if _cache is None:
        _cache = Cache()
    return _cache
