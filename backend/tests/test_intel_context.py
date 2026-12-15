"""New threat-intel sources (mocked HTTP) and login-context detections."""
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.integrations import threat_intel as ti
from app.services import login_context, risk_scoring

PUBLIC = "8.8.4.4"
TOR = "185.220.101.1"
DROPPED = "103.14.26.9"

SPAMHAUS = "\n".join([
    json.dumps({"cidr": "103.14.26.0/24", "sblid": "SBL123", "rir": "apnic"}),
    json.dumps({"type": "metadata", "timestamp": 1, "size": 1}),
])


def transport(calls=None):
    def handler(req: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(str(req.url))
        host, path = req.url.host, req.url.path
        if host == "check.torproject.org":
            return httpx.Response(200, text=f"# exits\n{TOR}\n1.2.3.4\n")
        if host == "www.spamhaus.org":
            return httpx.Response(200, text=SPAMHAUS)
        if host == "api.greynoise.io":
            ip = path.rsplit("/", 1)[1]
            if ip == TOR:
                return httpx.Response(200, json={"ip": ip, "noise": True, "riot": False, "classification": "malicious",
                                                 "name": "unknown", "last_seen": "2026-11-12"})
            return httpx.Response(404, json={"message": "IP not observed"})
        if host == "ipinfo.io":
            ip = path.split("/")[1]
            loc = {"8.8.4.4": ("Mountain View", "US", "37.4,-122.1"), TOR: ("Berlin", "DE", "52.5,13.4"),
                   "1.1.1.1": ("Sydney", "AU", "-33.9,151.2")}.get(ip, ("Paris", "FR", "48.9,2.3"))
            return httpx.Response(200, json={"ip": ip, "city": loc[0], "country": loc[1], "loc": loc[2], "org": "AS15169 Example"})
        if host == "lists.blocklist.de":
            return httpx.Response(200, text=f"{DROPPED}\n5.6.7.8\nnot-an-ip\n")
        if host == "cinsscore.com":
            return httpx.Response(200, text="9.8.7.6\n")
        if host == "rules.emergingthreats.net":
            return httpx.Response(200, text="# compromised\n9.8.7.5\n")
        if host == "feodotracker.abuse.ch":
            return httpx.Response(200, text="# Feodo Tracker\n# ip\n9.8.7.4\n")
        return httpx.Response(404)
    return httpx.MockTransport(handler)


@pytest.fixture(autouse=True)
def fresh_feeds(client):
    ti._feeds.clear()
    from app.core.cache import get_cache
    get_cache()._memory.clear()
    yield


def by_provider(results):
    return {r["provider"]: r for r in results}


CFG = {"ti.free_feeds": True, "app.demo_mode": False, "ti.greynoise_api_key": "test-key"}


def test_free_sources_work_without_keys():
    with httpx.Client(transport=transport()) as c:
        r = by_provider(ti.enrich_indicator("ip", TOR, CFG, client=c))
    assert r["Tor exit list"]["verdict"] == "suspicious" and r["Tor exit list"]["data"]["tor_exit"]
    assert r["GreyNoise"]["verdict"] == "malicious"
    assert r["IPinfo"]["data"]["city"] == "Berlin" and r["IPinfo"]["data"]["lat"] == 52.5
    assert r["Spamhaus DROP"]["verdict"] == "unknown"
    assert r["AbuseIPDB"]["status"] == "not_configured"  # paid-key providers stay off without a key


def test_spamhaus_drop_listing_is_malicious():
    with httpx.Client(transport=transport()) as c:
        r = by_provider(ti.enrich_indicator("ip", DROPPED, CFG, client=c))
    assert r["Spamhaus DROP"]["verdict"] == "malicious" and r["Spamhaus DROP"]["data"]["network"] == "103.14.26.0/24"
    assert r["GreyNoise"]["summary"].startswith("Not seen mass-scanning")


def test_private_ips_and_disabled_free_feeds_send_nothing():
    calls: list[str] = []
    with httpx.Client(transport=transport(calls)) as c:
        ti.enrich_indicator("ip", "10.1.2.3", CFG, client=c)
        r = by_provider(ti.enrich_indicator("ip", PUBLIC, {**CFG, "ti.free_feeds": False, "ti.greynoise_api_key": ""}, client=c))
    assert calls == []
    assert r["Tor exit list"]["status"] == "not_configured"


def test_feed_failure_reports_error_not_clean():
    def broken(req):
        return httpx.Response(503)
    with httpx.Client(transport=httpx.MockTransport(broken)) as c:
        r = by_provider(ti.enrich_indicator("ip", PUBLIC, CFG, client=c))
    assert r["Tor exit list"]["status"] == "error" and r["Spamhaus DROP"]["status"] == "error"


def test_provider_status_lists_all_sources():
    names = {p["provider"]: p for p in ti.provider_status(CFG)}
    assert {"GreyNoise", "IPinfo", "Tor exit list", "Spamhaus DROP", "VirusTotal", "AbuseIPDB"} <= set(names)
    assert names["Tor exit list"]["configured"] and not names["VirusTotal"]["configured"]


# ---------------------------------------------------------------- login context
T0 = datetime(2026, 11, 12, 9, 0, tzinfo=timezone.utc)
GEO = {"8.8.4.4": {"city": "Mountain View", "country": "US", "lat": 37.4, "lon": -122.1},
       "1.1.1.1": {"city": "Sydney", "country": "AU", "lat": -33.9, "lon": 151.2},
       "9.9.9.9": {"city": "Oakland", "country": "US", "lat": 37.8, "lon": -122.3}}


def ok(i, minutes, ip, user="alice"):
    return {"id": f"s{i}", "event_time": T0 + timedelta(minutes=minutes), "outcome": "success", "src_ip": ip,
            "username": user, "target_system": "vpn-gw"}


def test_impossible_travel_detected():
    r = login_context.analyze([ok(1, 0, "8.8.4.4"), ok(2, 45, "1.1.1.1")], GEO.get, lambda u, b: [])
    d = r["detections"][0]
    assert d["classification"] == "suspected_impossible_travel"
    assert d["distance_km"] > 11000 and d["speed_kmh"] > 900
    assert "Mountain View" in d["description"] and "Sydney" in d["description"]


def test_nearby_or_slow_travel_is_not_flagged():
    near = login_context.analyze([ok(1, 0, "8.8.4.4"), ok(2, 5, "9.9.9.9")], GEO.get, lambda u, b: [])
    slow = login_context.analyze([ok(1, 0, "8.8.4.4"), ok(2, 60 * 20, "1.1.1.1")], GEO.get, lambda u, b: [])
    assert near["detections"] == [] and slow["detections"] == []


def test_private_ips_are_never_geolocated():
    asked: list[str] = []
    login_context.analyze([ok(1, 0, "10.0.0.5"), ok(2, 1, "172.18.0.1")], lambda ip: asked.append(ip), lambda u, b: [])
    assert asked == []


def test_unfamiliar_source_against_baseline_and_previous_login_counts_for_travel():
    past = [{"id": "p1", "event_time": T0 - timedelta(minutes=30), "src_ip": "8.8.4.4", "username": "alice",
             "target_system": "vpn-gw"}]
    r = login_context.analyze([ok(1, 0, "1.1.1.1")], GEO.get, lambda u, b: past)
    assert [f["type"] for f in r["findings"]] == ["unfamiliar_source"]
    assert r["detections"] and r["detections"][0]["event_ids"] == ["p1", "s1"]
    none = login_context.analyze([ok(1, 0, "8.8.4.4")], GEO.get, lambda u, b: [])
    assert none["findings"][0]["type"] == "no_baseline"


def test_risk_scoring_counts_tor_and_impossible_travel_once():
    trip = login_context.analyze([ok(1, 0, "8.8.4.4"), ok(2, 45, "1.1.1.1")], GEO.get, lambda u, b: [])
    analysis = {"detections": trip["detections"], "stats": {"unique_target_systems": 1}, "context": trip}
    enrichment = [{"type": "ip", "value": TOR, "results": [
        {"provider": "Tor exit list", "status": "success", "verdict": "suspicious", "data": {"tor_exit": True}},
        {"provider": "IPinfo", "status": "success", "verdict": "unknown", "data": {}}]}]
    risk = risk_scoring.score(alerts=[], analysis=analysis, enrichment=enrichment, mitre=[], related_cases=[])
    names = [f["factor"] for f in risk["factors"]]
    assert "Impossible travel" in names and "Anonymised source (Tor)" in names
    assert not any(n.startswith("Threat intel") for n in names)  # Tor is not double-counted as reputation
    assert risk["assessment"] == "likely_malicious"


def test_greynoise_requires_its_free_key():
    calls: list[str] = []
    with httpx.Client(transport=transport(calls)) as c:
        r = by_provider(ti.enrich_indicator("ip", TOR, {**CFG, "ti.greynoise_api_key": ""}, client=c))
    assert r["GreyNoise"]["status"] == "not_configured"
    assert not any("greynoise" in u for u in calls)


def test_real_baseline_never_includes_simulated_logins(client):
    from app.core.database import SessionLocal
    from app.services.alert_ingestion import store_alerts_ex

    def success(ip, minutes_ago):
        t = (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).isoformat()
        return {"id": f"{ip}-{minutes_ago}-zoe", "timestamp": t, "agent": {"name": "h"},
                "full_log": f"sshd[1]: Accepted password for zoe from {ip} port 22 ssh2",
                "rule": {"id": "5715", "level": 3, "groups": ["sshd", "authentication_success"]},
                "data": {"srcip": ip, "dstuser": "zoe"}}

    db = SessionLocal()
    try:
        store_alerts_ex(db, [success("192.0.2.77", 120)], source="demo", simulated=True)
        store_alerts_ex(db, [success("10.9.9.9", 60)], source="syslog")
        now = datetime.now(timezone.utc)
        assert [h["src_ip"] for h in login_context.history(db, "zoe", now)] == ["10.9.9.9"]
        assert [h["src_ip"] for h in login_context.history(db, "zoe", now, simulated=True)] == ["192.0.2.77"]
    finally:
        db.close()


def test_community_blocklists_flag_listed_ips():
    with httpx.Client(transport=transport()) as c:
        r = by_provider(ti.enrich_indicator("ip", DROPPED, CFG, client=c))
    assert r["blocklist.de SSH"]["verdict"] == "malicious" and "SSH" in r["blocklist.de SSH"]["summary"]
    assert r["CINS Army"]["verdict"] == "unknown" and r["Feodo Tracker"]["status"] == "success"


def test_ip_list_parser_skips_comments_and_junk():
    assert ti.parse_ip_list("# header\n1.2.3.4\n  5.6.7.8  # note\nnot-an-ip\n\n") == frozenset({"1.2.3.4", "5.6.7.8"})


def test_blocklist_hit_raises_risk_once():
    from app.services import risk_scoring
    enrichment = [{"type": "ip", "value": DROPPED, "results": [
        {"provider": "blocklist.de SSH", "status": "success", "verdict": "malicious", "data": {"listed": True}},
        {"provider": "Spamhaus DROP", "status": "success", "verdict": "malicious", "data": {}}]}]
    analysis = {"detections": [], "stats": {}}
    risk = risk_scoring.score(alerts=[], analysis=analysis, enrichment=enrichment, mitre=[], related_cases=[])
    rep = [f for f in risk["factors"] if f["factor"].startswith("Threat intel")]
    assert len(rep) == 1 and rep[0]["points"] == 12 and "blocklist.de SSH" in rep[0]["detail"]
