"""Stores the result of the last verified Wazuh connection check in the cache."""
from __future__ import annotations

from typing import Any

from app.core.cache import get_cache

KEY = "socassist:wazuh:last_status"


def set_wazuh_status(status: dict[str, Any]) -> None:
    get_cache().set(KEY, status, ttl=7 * 24 * 3600)


def get_wazuh_status() -> dict[str, Any] | None:
    return get_cache().get(KEY)
