from datetime import datetime, timedelta, timezone

from app.services.auth_detection import Thresholds, analyze

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def ev(i, sec, outcome, ip, user, host="srv1", service="sshd"):
    return {"id": f"e{i}", "event_time": T0 + timedelta(seconds=sec), "outcome": outcome, "src_ip": ip,
            "username": user, "target_system": host, "service": service, "message": ""}


def classes(result):
    return {d["classification"] for d in result["detections"]}


def test_isolated_failures_are_only_observed():
    events = [ev(1, 0, "failure", "10.0.0.5", "alice"), ev(2, 10, "failure", "10.0.0.5", "alice"),
              ev(3, 20, "success", "10.0.0.5", "alice")]
    r = analyze(events, Thresholds())
    assert r["classification"] == "observed_failed_logins"
    assert classes(r) == {"observed_failed_logins"}
    assert r["stats"]["failed_logins"] == 2 and r["stats"]["successful_logins"] == 1


def test_repeated_failures_flag_brute_force():
    events = [ev(i, i * 10, "failure", "203.0.113.9", "root") for i in range(8)]
    r = analyze(events, Thresholds(brute_force_threshold=5, window_minutes=10))
    det = next(d for d in r["detections"] if d["classification"] == "suspected_brute_force")
    assert det["max_in_window"] == 8 and det["usernames"] == ["root"]
    assert det["severity"] == "high"  # privileged account


def test_failures_spread_out_do_not_trigger_window():
    events = [ev(i, i * 900, "failure", "203.0.113.9", "bob") for i in range(6)]  # every 15 min
    r = analyze(events, Thresholds(brute_force_threshold=5, window_minutes=10))
    assert "suspected_brute_force" not in classes(r)


def test_password_spraying_many_accounts():
    users = ["a", "b", "c", "d", "e", "f"]
    events = [ev(i, i * 15, "failure", "198.51.100.7", u) for i, u in enumerate(users)]
    r = analyze(events, Thresholds(spray_distinct_users=4))
    det = next(d for d in r["detections"] if d["classification"] == "suspected_password_spraying")
    assert det["distinct_accounts"] == 6
    assert det["confidence"] == "high"


def test_failures_followed_by_success_is_suspected_not_confirmed():
    events = [ev(i, i * 20, "failure", "192.0.2.10", "deploy") for i in range(6)]
    events.append(ev(99, 200, "success", "192.0.2.10", "deploy"))
    r = analyze(events, Thresholds())
    assert r["classification"] == "suspected_account_compromise"
    det = next(d for d in r["detections"] if d["classification"] == "suspected_account_compromise")
    assert det["failures_from_same_ip"] == 6
    assert "requires verification" in det["description"]
    assert all("confirmed" not in d["classification"] for d in r["detections"])


def test_invalid_user_enumeration():
    events = [ev(i, i * 5, "invalid_user", "203.0.113.50", f"user{i}") for i in range(4)]
    r = analyze(events, Thresholds(invalid_user_threshold=3, spray_distinct_users=10))
    assert "suspected_user_enumeration" in classes(r)


def test_grouping_by_ip_account_and_system():
    events = [ev(1, 0, "failure", "1.1.1.1", "x", "h1"), ev(2, 1, "failure", "1.1.1.1", "y", "h2"),
              ev(3, 2, "failure", "2.2.2.2", "x", "h1")]
    r = analyze(events, Thresholds())
    g = r["groups"]
    assert {x["src_ip"] for x in g["by_source_ip"]} == {"1.1.1.1", "2.2.2.2"}
    assert next(x for x in g["by_account"] if x["username"] == "x")["failures"] == 2
    assert next(x for x in g["by_target_system"] if x["target_system"] == "h1")["source_ips"] == ["1.1.1.1", "2.2.2.2"]


def test_no_events():
    r = analyze([], Thresholds())
    assert r["classification"] == "no_suspicious_activity" and r["detections"] == []
