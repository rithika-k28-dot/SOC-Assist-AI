"""Login context: what an analyst checks beyond reputation.

* Impossible travel – two successful logins for one account from places too far apart for
  the time between them (faster than a commercial flight).
* Unfamiliar source – a successful login from an IP the account has not used successfully in
  the baseline period. Informational on its own; it raises risk when combined with other signals.

Geolocation comes from IPinfo (public IPs only). Private addresses are never geolocated.
"""
from __future__ import annotations

import math
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from sqlalchemy.orm import Session

from app.models import AuthenticationEvent
from app.services.ioc_extraction import ip_kind

MAX_SPEED_KMH = 900.0   # faster than an airliner
MIN_DISTANCE_KM = 500.0  # ignore nearby cities and geolocation error
BASELINE_DAYS = 30

Geo = Callable[[str], dict[str, Any] | None]


def haversine_km(a: dict[str, Any], b: dict[str, Any]) -> float:
    lat1, lon1, lat2, lon2 = map(math.radians, (a["lat"], a["lon"], b["lat"], b["lon"]))
    h = math.sin((lat2 - lat1) / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2
    return 2 * 6371.0 * math.asin(math.sqrt(h))


def _place(g: dict[str, Any] | None) -> str:
    if not g:
        return "unknown location"
    return ", ".join(x for x in (g.get("city"), g.get("country")) if x) or "unknown location"


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def history(db: Session, user: str, before: datetime, simulated: bool = False) -> list[dict[str, Any]]:
    """Successful logins before `before`. Real cases are compared with real history only."""
    rows = (db.query(AuthenticationEvent)
            .filter(AuthenticationEvent.username == user, AuthenticationEvent.outcome == "success",
                    AuthenticationEvent.event_time < before, AuthenticationEvent.is_simulated.is_(simulated),
                    AuthenticationEvent.event_time >= before - timedelta(days=BASELINE_DAYS))
            .order_by(AuthenticationEvent.event_time).limit(500).all())
    return [{"id": str(e.id), "event_time": _aware(e.event_time), "src_ip": e.src_ip, "username": e.username,
             "target_system": e.target_system} for e in rows]


def analyze(events: list[dict[str, Any]], geo: Geo, prior: Callable[[str, datetime], list[dict[str, Any]]]) -> dict[str, Any]:
    successes = sorted((e for e in events if e["outcome"] == "success" and e.get("username")),
                       key=lambda e: e["event_time"])
    locations: dict[str, dict[str, Any] | None] = {}

    def where(ip: str | None) -> dict[str, Any] | None:
        if not ip or ip_kind(ip) != "public":
            return None
        if ip not in locations:
            locations[ip] = geo(ip)
        return locations[ip]

    detections: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    by_user: dict[str, list[dict[str, Any]]] = {}
    for e in successes:
        by_user.setdefault(e["username"], []).append(e)

    for user, logins in by_user.items():
        past = prior(user, logins[0]["event_time"])
        known_ips = {p["src_ip"] for p in past if p.get("src_ip")}
        for e in logins:
            if not e.get("src_ip"):
                continue
            if not past:
                findings.append({"type": "no_baseline", "username": user, "src_ip": e["src_ip"],
                                 "description": f"No successful logins for '{user}' in the previous {BASELINE_DAYS} days to compare against."})
            elif e["src_ip"] not in known_ips:
                findings.append({"type": "unfamiliar_source", "username": user, "src_ip": e["src_ip"],
                                 "location": _place(where(e["src_ip"])),
                                 "description": (f"First successful login for '{user}' from {e['src_ip']} "
                                                 f"({_place(where(e['src_ip']))}) in {BASELINE_DAYS} days; "
                                                 f"{len(known_ips)} previously used source(s).")})
            known_ips.add(e["src_ip"])

        # Impossible travel across the previous login (baseline) and the logins in this window.
        chain = ([past[-1]] if past else []) + logins
        for a, b in zip(chain, chain[1:]):
            if a.get("src_ip") == b.get("src_ip"):
                continue
            ga, gb = where(a.get("src_ip")), where(b.get("src_ip"))
            if not ga or not gb:
                continue
            km = haversine_km(ga, gb)
            hours = max((b["event_time"] - a["event_time"]).total_seconds() / 3600, 1 / 60)
            speed = km / hours
            if km >= MIN_DISTANCE_KM and speed > MAX_SPEED_KMH:
                detections.append({
                    "type": "impossible_travel",
                    "classification": "suspected_impossible_travel",
                    "severity": "high",
                    "src_ip": b["src_ip"], "usernames": [user],
                    "target_systems": sorted({x.get("target_system") or "<unknown>" for x in (a, b)}),
                    "count": 2,
                    "window_start": a["event_time"].isoformat(), "window_end": b["event_time"].isoformat(),
                    "event_ids": [str(a["id"]), str(b["id"])],
                    "description": (f"'{user}' logged in from {_place(ga)} ({a['src_ip']}) and then {_place(gb)} "
                                    f"({b['src_ip']}) {hours * 60:.0f} min later: {km:,.0f} km at {speed:,.0f} km/h, "
                                    "faster than any flight. Possible stolen credentials or a VPN; verify with the user."),
                    "confidence": "medium",
                    "distance_km": round(km), "speed_kmh": round(speed),
                })
    return {
        "detections": detections,
        "findings": findings,
        "locations": {ip: {k: g.get(k) for k in ("city", "region", "country", "org", "lat", "lon")}
                      for ip, g in locations.items() if g},
        "baseline_days": BASELINE_DAYS,
    }
