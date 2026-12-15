"""Wazuh SIEM integration.

Wazuh 4.x exposes two relevant endpoints:

* Wazuh **server API** (default port 55000) – JWT auth via
  ``POST /security/user/authenticate``; used to verify the manager and list agents.
* Wazuh **indexer** (OpenSearch, default port 9200) – stores alerts in the
  ``wazuh-alerts-*`` indices; alerts are retrieved with ``_search``.

Connection status is only reported as "connected" after a live request succeeds.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

AUTH_GROUPS = [
    "authentication_failed",
    "authentication_failures",
    "authentication_success",
    "invalid_login",
    "sshd",
    "pam",
    "win_authentication_failed",
]


class WazuhError(Exception):
    pass


class WazuhClient:
    def __init__(self, cfg: dict[str, Any], transport: httpx.BaseTransport | None = None) -> None:
        self.api_url = (cfg.get("wazuh.api_url") or "").rstrip("/")
        self.api_user = cfg.get("wazuh.api_user") or ""
        self.api_password = cfg.get("wazuh.api_password") or ""
        self.indexer_url = (cfg.get("wazuh.indexer_url") or "").rstrip("/")
        self.indexer_user = cfg.get("wazuh.indexer_user") or ""
        self.indexer_password = cfg.get("wazuh.indexer_password") or ""
        self.alert_index = cfg.get("wazuh.alert_index") or "wazuh-alerts-*"
        self.verify = bool(cfg.get("wazuh.verify_ssl"))
        self._transport = transport

    # ------------------------------------------------------------------ helpers
    @property
    def api_configured(self) -> bool:
        return bool(self.api_url and self.api_user and self.api_password)

    @property
    def indexer_configured(self) -> bool:
        return bool(self.indexer_url and self.indexer_user and self.indexer_password)

    def _client(self) -> httpx.Client:
        return httpx.Client(verify=self.verify, timeout=20.0, transport=self._transport)

    def _api_token(self, client: httpx.Client) -> str:
        r = client.post(
            f"{self.api_url}/security/user/authenticate",
            auth=(self.api_user, self.api_password),
        )
        if r.status_code != 200:
            raise WazuhError(f"Wazuh API authentication failed (HTTP {r.status_code})")
        token = r.json().get("data", {}).get("token")
        if not token:
            raise WazuhError("Wazuh API returned no token")
        return token

    # ------------------------------------------------------------------ status
    def test_connection(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "configured": self.api_configured or self.indexer_configured,
            "api": {"configured": self.api_configured, "status": "not_configured"},
            "indexer": {"configured": self.indexer_configured, "status": "not_configured"},
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }
        with self._client() as client:
            if self.api_configured:
                try:
                    token = self._api_token(client)
                    headers = {"Authorization": f"Bearer {token}"}
                    info = client.get(f"{self.api_url}/", headers=headers).json().get("data", {})
                    agents = client.get(
                        f"{self.api_url}/agents", headers=headers, params={"limit": 1}
                    ).json().get("data", {})
                    result["api"].update(
                        status="connected",
                        version=info.get("api_version"),
                        hostname=info.get("hostname"),
                        total_agents=agents.get("total_affected_items"),
                    )
                except Exception as exc:
                    result["api"].update(status="error", error=str(exc)[:300])
            if self.indexer_configured:
                try:
                    auth = (self.indexer_user, self.indexer_password)
                    r = client.get(f"{self.indexer_url}/", auth=auth)
                    r.raise_for_status()
                    c = client.get(f"{self.indexer_url}/{self.alert_index}/_count", auth=auth)
                    c.raise_for_status()
                    result["indexer"].update(
                        status="connected",
                        cluster=r.json().get("cluster_name"),
                        version=r.json().get("version", {}).get("number"),
                        alert_count=c.json().get("count"),
                    )
                except Exception as exc:
                    result["indexer"].update(status="error", error=str(exc)[:300])
        result["connected"] = result["indexer"]["status"] == "connected"
        return result

    # ------------------------------------------------------------------ alerts
    def build_query(
        self,
        since: datetime,
        until: datetime | None = None,
        auth_only: bool = True,
        min_level: int = 0,
        size: int = 500,
        search_after: list[Any] | None = None,
    ) -> dict[str, Any]:
        filters: list[dict[str, Any]] = [
            {"range": {"timestamp": {"gte": since.isoformat(), "lte": (until or datetime.now(timezone.utc)).isoformat()}}}
        ]
        if min_level:
            filters.append({"range": {"rule.level": {"gte": min_level}}})
        if auth_only:
            filters.append({"terms": {"rule.groups": AUTH_GROUPS}})
        body: dict[str, Any] = {
            "size": size,
            "sort": [{"timestamp": {"order": "asc"}}, {"_id": {"order": "asc"}}],
            "query": {"bool": {"filter": filters}},
        }
        if search_after:
            body["search_after"] = search_after
        return body

    def fetch_alerts(
        self, hours: int = 24, auth_only: bool = True, min_level: int = 0, limit: int = 2000,
        since: datetime | None = None,
    ) -> list[dict[str, Any]]:
        if not self.indexer_configured:
            raise WazuhError("Wazuh indexer is not configured")
        since = since or datetime.now(timezone.utc) - timedelta(hours=hours)
        alerts: list[dict[str, Any]] = []
        search_after = None
        with self._client() as client:
            while len(alerts) < limit:
                body = self.build_query(since, auth_only=auth_only, min_level=min_level,
                                        size=min(500, limit - len(alerts)), search_after=search_after)
                r = client.post(
                    f"{self.indexer_url}/{self.alert_index}/_search",
                    json=body,
                    auth=(self.indexer_user, self.indexer_password),
                )
                if r.status_code != 200:
                    raise WazuhError(f"Indexer search failed (HTTP {r.status_code}): {r.text[:200]}")
                hits = r.json().get("hits", {}).get("hits", [])
                if not hits:
                    break
                for h in hits:
                    src = h.get("_source", {})
                    src.setdefault("id", h.get("_id"))
                    alerts.append(src)
                search_after = hits[-1].get("sort")
                if not search_after or len(hits) < body["size"]:
                    break
        return alerts
