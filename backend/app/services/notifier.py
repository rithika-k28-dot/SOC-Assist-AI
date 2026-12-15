"""Outbound notifications to Slack, Mattermost, Discord or any JSON webhook."""
from __future__ import annotations

import logging
from typing import Any

import httpx

log = logging.getLogger(__name__)


def send_webhook(url: str, text: str, data: dict[str, Any] | None = None, timeout: float = 8.0) -> dict[str, Any]:
    # "text" is read by Slack/Mattermost, "content" by Discord; generic receivers can use "data".
    body = {"text": text, "content": text[:1900], "data": data or {}}
    try:
        r = httpx.post(url, json=body, timeout=timeout)
        return {"sent": r.status_code < 300, "status_code": r.status_code}
    except httpx.HTTPError as exc:
        log.warning("Webhook notification failed: %s", exc)
        return {"sent": False, "error": str(exc)[:200]}


def notify_investigation(cfg: dict[str, Any], case: dict[str, Any], risk: dict[str, Any], classification: str) -> None:
    url = cfg.get("notify.webhook_url") or ""
    if not url or risk["score"] < int(cfg.get("notify.min_risk", 70)):
        return
    text = (f":rotating_light: SOCAssist {case['case_number']} risk {risk['score']}/100 ({risk['level']}): "
            f"{case['title']} | {classification.replace('_', ' ')} | awaiting analyst review")
    send_webhook(url, text, {"case_number": case["case_number"], "risk_score": risk["score"],
                             "risk_level": risk["level"], "classification": classification})
