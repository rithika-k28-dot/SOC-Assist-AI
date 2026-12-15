"""Failed-login / authentication attack detection engine.

Classification vocabulary (deliberately conservative):

* ``observed_failed_logins``      – failures exist but stay below every threshold.
* ``suspected_user_enumeration``  – repeated attempts against non-existent accounts.
* ``suspected_brute_force``       – many failures against one account from one IP in a window.
* ``suspected_password_spraying`` – one IP tries many distinct accounts in a window.
* ``suspected_account_compromise``– a successful login after repeated failures from the
  same IP or against the same account. This is a *suspicion* requiring verification.

The engine never outputs "confirmed compromise"; only an analyst disposition can.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

PRIVILEGED_ACCOUNTS = {"root", "admin", "administrator", "sysadmin", "oracle", "postgres", "ubuntu", "ec2-user"}

CLASSIFICATION_RANK = {
    "no_suspicious_activity": 0,
    "observed_failed_logins": 1,
    "suspected_user_enumeration": 2,
    "suspected_brute_force": 3,
    "suspected_password_spraying": 3,
    "suspected_impossible_travel": 4,
    "suspected_account_compromise": 4,
}


@dataclass
class Thresholds:
    window_minutes: int = 10
    brute_force_threshold: int = 5
    spray_distinct_users: int = 4
    success_after_failures: int = 3
    invalid_user_threshold: int = 3

    @classmethod
    def from_config(cls, cfg: dict[str, Any]) -> Thresholds:
        return cls(
            window_minutes=int(cfg.get("detection.window_minutes", 10)),
            brute_force_threshold=int(cfg.get("detection.brute_force_threshold", 5)),
            spray_distinct_users=int(cfg.get("detection.spray_distinct_users", 4)),
            success_after_failures=int(cfg.get("detection.success_after_failures", 3)),
            invalid_user_threshold=int(cfg.get("detection.invalid_user_threshold", 3)),
        )


def _is_fail(e: dict[str, Any]) -> bool:
    return e["outcome"] in ("failure", "invalid_user")


def _max_in_window(times: list[datetime], window: timedelta) -> tuple[int, datetime | None, datetime | None]:
    """Max number of events inside any sliding window (two pointers)."""
    times = sorted(times)
    best, bs, be, j = 0, None, None, 0
    for i, t in enumerate(times):
        while t - times[j] > window:
            j += 1
        if i - j + 1 > best:
            best, bs, be = i - j + 1, times[j], t
    return best, bs, be


def _distinct_users_in_window(evts: list[dict[str, Any]], window: timedelta) -> tuple[int, list[str], datetime | None, datetime | None]:
    evts = sorted(evts, key=lambda e: e["event_time"])
    best: tuple[int, list[str], datetime | None, datetime | None] = (0, [], None, None)
    j = 0
    counts: dict[str, int] = defaultdict(int)
    for i, e in enumerate(evts):
        counts[e.get("username") or "<unknown>"] += 1
        while e["event_time"] - evts[j]["event_time"] > window:
            u = evts[j].get("username") or "<unknown>"
            counts[u] -= 1
            if counts[u] == 0:
                del counts[u]
            j += 1
        if len(counts) > best[0]:
            best = (len(counts), sorted(counts), evts[j]["event_time"], e["event_time"])
    return best


def analyze(events: list[dict[str, Any]], th: Thresholds) -> dict[str, Any]:
    """Analyse authentication events.

    Each event dict needs: id, event_time, outcome, src_ip, username, target_system, service.
    """
    window = timedelta(minutes=th.window_minutes)
    events = sorted(events, key=lambda e: e["event_time"])
    failures = [e for e in events if _is_fail(e)]
    successes = [e for e in events if e["outcome"] == "success"]

    def _iso(d: datetime | None) -> str | None:
        return d.isoformat() if d else None

    # ---------------------------------------------------------------- grouping
    by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_user: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_target: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in events:
        by_ip[e.get("src_ip") or "<unknown>"].append(e)
        by_user[e.get("username") or "<unknown>"].append(e)
        by_target[e.get("target_system") or "<unknown>"].append(e)

    def _group_summary(key: str, evts: list[dict[str, Any]], field: str) -> dict[str, Any]:
        f = [e for e in evts if _is_fail(e)]
        mx, ws, we = _max_in_window([e["event_time"] for e in f], window) if f else (0, None, None)
        return {
            field: key,
            "total": len(evts),
            "failures": len(f),
            "invalid_user": sum(1 for e in evts if e["outcome"] == "invalid_user"),
            "successes": sum(1 for e in evts if e["outcome"] == "success"),
            "source_ips": sorted({e.get("src_ip") or "<unknown>" for e in evts}),
            "usernames": sorted({e.get("username") or "<unknown>" for e in evts}),
            "target_systems": sorted({e.get("target_system") or "<unknown>" for e in evts}),
            "max_failures_in_window": mx,
            "first_seen": _iso(evts[0]["event_time"]),
            "last_seen": _iso(evts[-1]["event_time"]),
        }

    groups = {
        "by_source_ip": sorted((_group_summary(k, v, "src_ip") for k, v in by_ip.items()),
                               key=lambda g: -g["failures"]),
        "by_account": sorted((_group_summary(k, v, "username") for k, v in by_user.items()),
                             key=lambda g: -g["failures"]),
        "by_target_system": sorted((_group_summary(k, v, "target_system") for k, v in by_target.items()),
                                   key=lambda g: -g["failures"]),
    }

    detections: list[dict[str, Any]] = []

    # --------------------------------------------- brute force (ip + account)
    ip_user: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for e in failures:
        ip_user[(e.get("src_ip") or "<unknown>", e.get("username") or "<unknown>")].append(e)
    for (ip, user), evts in ip_user.items():
        mx, ws, we = _max_in_window([e["event_time"] for e in evts], window)
        if mx >= th.brute_force_threshold:
            detections.append({
                "type": "repeated_failed_logins",
                "classification": "suspected_brute_force",
                "severity": "high" if user in PRIVILEGED_ACCOUNTS or mx >= th.brute_force_threshold * 3 else "medium",
                "src_ip": ip, "usernames": [user],
                "target_systems": sorted({e.get("target_system") or "<unknown>" for e in evts}),
                "count": len(evts), "max_in_window": mx,
                "window_start": _iso(ws), "window_end": _iso(we),
                "event_ids": [str(e["id"]) for e in evts][:200],
                "description": (f"{mx} failed logins for account '{user}' from {ip} within "
                                f"{th.window_minutes} min (threshold {th.brute_force_threshold}); "
                                f"{len(evts)} failures in total."),
                "confidence": "high" if mx >= th.brute_force_threshold * 2 else "medium",
            })

    # --------------------------------------------- password spraying (multi-account)
    fail_by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in failures:
        fail_by_ip[e.get("src_ip") or "<unknown>"].append(e)
    for ip, evts in fail_by_ip.items():
        n, users, ws, we = _distinct_users_in_window(evts, window)
        if n >= th.spray_distinct_users:
            per_user = defaultdict(int)
            for e in evts:
                per_user[e.get("username") or "<unknown>"] += 1
            avg = sum(per_user.values()) / max(len(per_user), 1)
            detections.append({
                "type": "multiple_accounts_targeted",
                "classification": "suspected_password_spraying",
                "severity": "high",
                "src_ip": ip, "usernames": users,
                "target_systems": sorted({e.get("target_system") or "<unknown>" for e in evts}),
                "count": len(evts), "distinct_accounts": n,
                "window_start": _iso(ws), "window_end": _iso(we),
                "event_ids": [str(e["id"]) for e in evts][:200],
                "description": (f"{n} distinct accounts targeted from {ip} within {th.window_minutes} min "
                                f"(threshold {th.spray_distinct_users}); average {avg:.1f} attempts per account."),
                "confidence": "high" if avg <= 3 else "medium",
            })

    # --------------------------------------------- user enumeration (invalid users)
    for ip, evts in fail_by_ip.items():
        inv = [e for e in evts if e["outcome"] == "invalid_user"]
        if len(inv) >= th.invalid_user_threshold:
            detections.append({
                "type": "invalid_user_attempts",
                "classification": "suspected_user_enumeration",
                "severity": "medium",
                "src_ip": ip, "usernames": sorted({e.get("username") or "<unknown>" for e in inv}),
                "target_systems": sorted({e.get("target_system") or "<unknown>" for e in inv}),
                "count": len(inv),
                "window_start": _iso(inv[0]["event_time"]), "window_end": _iso(inv[-1]["event_time"]),
                "event_ids": [str(e["id"]) for e in inv][:200],
                "description": f"{len(inv)} login attempts for non-existent accounts from {ip}.",
                "confidence": "medium",
            })

    # --------------------------------------------- failures followed by success
    lookback = max(window * 6, timedelta(hours=1))
    for s in successes:
        ip, user = s.get("src_ip"), s.get("username")
        prior = [e for e in failures
                 if s["event_time"] - lookback <= e["event_time"] <= s["event_time"]
                 and ((ip and e.get("src_ip") == ip) or (user and e.get("username") == user))]
        if len(prior) >= th.success_after_failures:
            same_ip = [e for e in prior if ip and e.get("src_ip") == ip]
            detections.append({
                "type": "failed_then_successful_login",
                "classification": "suspected_account_compromise",
                "severity": "critical" if (user in PRIVILEGED_ACCOUNTS or len(same_ip) >= th.brute_force_threshold) else "high",
                "src_ip": ip or "<unknown>", "usernames": [user or "<unknown>"],
                "target_systems": [s.get("target_system") or "<unknown>"],
                "count": len(prior), "failures_from_same_ip": len(same_ip),
                "success_time": _iso(s["event_time"]),
                "window_start": _iso(prior[0]["event_time"]), "window_end": _iso(s["event_time"]),
                "event_ids": [str(e["id"]) for e in prior][:199] + [str(s["id"])],
                "description": (f"Successful {s.get('service') or ''} login for '{user}' from {ip} at "
                                f"{s['event_time'].isoformat()} after {len(prior)} failed attempts "
                                f"({len(same_ip)} from the same IP) in the preceding {int(lookback.total_seconds() // 60)} min. "
                                "Possible account compromise – requires verification."),
                "confidence": "high" if len(same_ip) >= th.brute_force_threshold else "medium",
            })

    # --------------------------------------------- SSH specific
    ssh = [e for e in events if (e.get("service") or "").startswith("ssh")]
    ssh_summary = {
        "events": len(ssh),
        "failures": sum(1 for e in ssh if _is_fail(e)),
        "successes": sum(1 for e in ssh if e["outcome"] == "success"),
        "root_attempts": sum(1 for e in ssh if (e.get("username") or "") == "root"),
        "source_ips": sorted({e.get("src_ip") or "<unknown>" for e in ssh}),
    }

    if detections:
        overall = max(detections, key=lambda d: CLASSIFICATION_RANK[d["classification"]])["classification"]
    elif failures:
        overall = "observed_failed_logins"
        detections.append({
            "type": "observed_failed_logins",
            "classification": "observed_failed_logins",
            "severity": "low",
            "src_ip": ", ".join(sorted({e.get("src_ip") or "<unknown>" for e in failures}))[:200],
            "usernames": sorted({e.get("username") or "<unknown>" for e in failures}),
            "target_systems": sorted({e.get("target_system") or "<unknown>" for e in failures}),
            "count": len(failures),
            "window_start": _iso(failures[0]["event_time"]), "window_end": _iso(failures[-1]["event_time"]),
            "event_ids": [str(e["id"]) for e in failures][:200],
            "description": (f"{len(failures)} failed login(s) observed; below all detection thresholds "
                            "(consistent with ordinary user error)."),
            "confidence": "high",
        })
    else:
        overall = "no_suspicious_activity"

    timeline = [
        {
            "id": str(e["id"]), "time": _iso(e["event_time"]), "outcome": e["outcome"],
            "src_ip": e.get("src_ip"), "username": e.get("username"),
            "target_system": e.get("target_system"), "service": e.get("service"),
            "message": (e.get("message") or "")[:300],
        }
        for e in events
    ]
    return {
        "thresholds": th.__dict__,
        "classification": overall,
        "stats": {
            "total_events": len(events),
            "failed_logins": sum(1 for e in events if e["outcome"] == "failure"),
            "invalid_user_attempts": sum(1 for e in events if e["outcome"] == "invalid_user"),
            "successful_logins": len(successes),
            "unique_source_ips": len({e.get("src_ip") for e in events if e.get("src_ip")}),
            "unique_accounts": len({e.get("username") for e in events if e.get("username")}),
            "unique_target_systems": len({e.get("target_system") for e in events if e.get("target_system")}),
            "first_event": _iso(events[0]["event_time"]) if events else None,
            "last_event": _iso(events[-1]["event_time"]) if events else None,
        },
        "groups": groups,
        "ssh": ssh_summary,
        "detections": detections,
        "timeline": timeline,
    }
