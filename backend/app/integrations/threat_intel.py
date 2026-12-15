"""Threat intelligence connectors.

Each provider returns a dict:
    {provider, status, verdict, score, summary, data, is_simulated}

status values
* ``success``        – live API response
* ``not_configured`` – no API key; nothing was queried
* ``error``          – the API call failed
* ``simulated``      – demo-mode sample data (clearly labelled, never presented as real)
* ``local``          – facts derived locally (e.g. IP address classification)
* ``not_applicable`` – provider does not support this indicator type
"""
from __future__ import annotations

import base64
import ipaddress
import json
import time
from pathlib import Path
from typing import Any

import httpx

from app.core.cache import get_cache
from app.core.config import get_settings
from app.services.ioc_extraction import ip_kind

TIMEOUT = 15.0


def _result(provider: str, status: str, verdict: str = "unknown", score: float | None = None,
            summary: str = "", data: dict[str, Any] | None = None, simulated: bool = False) -> dict[str, Any]:
    return {"provider": provider, "status": status, "verdict": verdict, "score": score,
            "summary": summary, "data": data or {}, "is_simulated": simulated}


# ---------------------------------------------------------------- live providers
def abuseipdb(ip: str, key: str, client: httpx.Client) -> dict[str, Any]:
    r = client.get("https://api.abuseipdb.com/api/v2/check",
                   params={"ipAddress": ip, "maxAgeInDays": 90},
                   headers={"Key": key, "Accept": "application/json"})
    r.raise_for_status()
    d = r.json().get("data", {})
    score = d.get("abuseConfidenceScore", 0)
    verdict = "malicious" if score >= 75 else "suspicious" if score >= 25 else "benign" if d.get("totalReports", 0) == 0 else "unknown"
    return _result("AbuseIPDB", "success", verdict, score,
                   f"Abuse confidence {score}%, {d.get('totalReports', 0)} reports (90d), "
                   f"country {d.get('countryCode')}, ISP {d.get('isp')}, usage {d.get('usageType')}",
                   {k: d.get(k) for k in ("abuseConfidenceScore", "totalReports", "countryCode", "isp",
                                          "usageType", "domain", "isTor", "lastReportedAt")})


def virustotal(ioc_type: str, value: str, key: str, client: httpx.Client) -> dict[str, Any]:
    if ioc_type == "ip":
        path = f"ip_addresses/{value}"
    elif ioc_type == "domain":
        path = f"domains/{value}"
    elif ioc_type == "hash":
        path = f"files/{value}"
    elif ioc_type == "url":
        path = "urls/" + base64.urlsafe_b64encode(value.encode()).decode().strip("=")
    else:
        return _result("VirusTotal", "not_applicable")
    r = client.get(f"https://www.virustotal.com/api/v3/{path}", headers={"x-apikey": key})
    if r.status_code == 404:
        return _result("VirusTotal", "success", "unknown", 0, "Not found in VirusTotal")
    r.raise_for_status()
    attrs = r.json().get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    mal, sus = stats.get("malicious", 0), stats.get("suspicious", 0)
    verdict = "malicious" if mal >= 3 else "suspicious" if (mal + sus) >= 1 else "benign"
    return _result("VirusTotal", "success", verdict, float(mal),
                   f"{mal} malicious / {sus} suspicious of {sum(stats.values()) if stats else 0} engines; "
                   f"reputation {attrs.get('reputation')}",
                   {"last_analysis_stats": stats, "reputation": attrs.get("reputation"),
                    "as_owner": attrs.get("as_owner"), "country": attrs.get("country")})


def shodan(ip: str, key: str, client: httpx.Client) -> dict[str, Any]:
    r = client.get(f"https://api.shodan.io/shodan/host/{ip}", params={"key": key, "minify": "true"})
    if r.status_code == 404:
        return _result("Shodan", "success", "unknown", None, "No Shodan information for this IP")
    r.raise_for_status()
    d = r.json()
    vulns = list(d.get("vulns", []) or [])
    return _result("Shodan", "success", "unknown", None,
                   f"Open ports {d.get('ports')}, org {d.get('org')}, OS {d.get('os')}, {len(vulns)} known CVEs",
                   {"ports": d.get("ports"), "org": d.get("org"), "isp": d.get("isp"), "os": d.get("os"),
                    "hostnames": d.get("hostnames"), "country": d.get("country_name"), "vulns": vulns[:20],
                    "tags": d.get("tags")})


def otx(ioc_type: str, value: str, key: str, client: httpx.Client) -> dict[str, Any]:
    section = {"ip": "IPv4", "domain": "domain", "hash": "file", "url": "url"}.get(ioc_type)
    if not section:
        return _result("AlienVault OTX", "not_applicable")
    if ioc_type == "ip" and ":" in value:
        section = "IPv6"
    r = client.get(f"https://otx.alienvault.com/api/v1/indicators/{section}/{value}/general",
                   headers={"X-OTX-API-KEY": key})
    r.raise_for_status()
    p = r.json().get("pulse_info", {})
    count = p.get("count", 0)
    names = [x.get("name") for x in p.get("pulses", [])[:5]]
    verdict = "suspicious" if count >= 1 else "unknown"
    return _result("AlienVault OTX", "success", verdict, float(count),
                   f"Referenced in {count} OTX pulses" + (f": {', '.join(n for n in names if n)}" if names else ""),
                   {"pulse_count": count, "pulses": names})


# ---------------------------------------------------------------- demo data
_demo_cache: dict[str, Any] | None = None


def _demo_intel() -> dict[str, Any]:
    global _demo_cache
    if _demo_cache is None:
        path = Path(get_settings().sample_data_dir) / "demo_threat_intel.json"
        _demo_cache = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    return _demo_cache


def simulated(provider: str, ioc_type: str, value: str) -> dict[str, Any] | None:
    entry = _demo_intel().get(f"{ioc_type}:{value}", {}).get(provider)
    if not entry:
        return None
    return _result(provider, "simulated", entry.get("verdict", "unknown"), entry.get("score"),
                   "[SIMULATED DEMO DATA] " + entry.get("summary", ""),
                   entry.get("data", {}), simulated=True)


# ---------------------------------------------------------------- free sources (no API key needed)
def greynoise(ip: str, key: str, client: httpx.Client) -> dict[str, Any]:
    """GreyNoise Community API: is this IP mass-scanning the internet, or a known benign service?"""
    r = client.get(f"https://api.greynoise.io/v3/community/{ip}", headers={"key": key} if key else {})
    if r.status_code == 404:
        return _result("GreyNoise", "success", "unknown", None,
                       "Not seen mass-scanning the internet, so this activity may be targeted rather than random", {"noise": False, "riot": False})
    if r.status_code == 429:
        raise RuntimeError("GreyNoise rate limit reached (add a free API key for more lookups)")
    r.raise_for_status()
    d = r.json()
    classification = d.get("classification") or "unknown"
    if d.get("riot"):
        verdict = "benign"
        summary = f"Known business service ({d.get('name')}): not a typical attacker"
    elif classification == "malicious":
        verdict, summary = "malicious", f"Mass-scanning the internet with malicious intent ({d.get('name') or 'unknown actor'})"
    elif classification == "benign":
        verdict, summary = "benign", f"Benign internet scanner ({d.get('name')})"
    else:
        verdict = "suspicious" if d.get("noise") else "unknown"
        summary = "Opportunistic internet-wide scanner (untargeted)" if d.get("noise") else "No GreyNoise classification"
    return _result("GreyNoise", "success", verdict, None, summary,
                   {k: d.get(k) for k in ("noise", "riot", "classification", "name", "last_seen", "link")})


def ipinfo(ip: str, token: str, client: httpx.Client) -> dict[str, Any]:
    """IPinfo: location and network owner. Coordinates feed impossible-travel detection."""
    r = client.get(f"https://ipinfo.io/{ip}/json", params={"token": token} if token else None)
    if r.status_code == 429:
        raise RuntimeError("IPinfo rate limit reached (add a free token for 50,000 lookups a month)")
    r.raise_for_status()
    d = r.json()
    lat = lon = None
    if d.get("loc") and "," in d["loc"]:
        lat, lon = (float(x) for x in d["loc"].split(",", 1))
    privacy = d.get("privacy") or {}
    flags = [k for k in ("vpn", "proxy", "tor", "relay", "hosting") if privacy.get(k)]
    place = ", ".join(x for x in (d.get("city"), d.get("region"), d.get("country")) if x) or "unknown location"
    summary = f"{place}; network {d.get('org') or 'unknown'}" + (f"; anonymiser: {', '.join(flags)}" if flags else "")
    return _result("IPinfo", "success", "suspicious" if flags else "unknown", None, summary,
                   {"city": d.get("city"), "region": d.get("region"), "country": d.get("country"), "lat": lat,
                    "lon": lon, "org": d.get("org"), "timezone": d.get("timezone"), "privacy_flags": flags})


TOR_LIST_URL = "https://check.torproject.org/torbulkexitlist"
SPAMHAUS_DROP_URL = "https://www.spamhaus.org/drop/drop_v4.json"
FEED_TTL = 6 * 3600
_feeds: dict[str, tuple[float, Any]] = {}


def _feed(name: str, url: str, parse, client: httpx.Client):
    """Download a public list at most every 6 hours; reuse the last copy if a refresh fails."""
    now = time.time()
    cached = _feeds.get(name)
    if cached and now - cached[0] < FEED_TTL:
        return cached[1]
    try:
        r = client.get(url, headers={"User-Agent": "SOCAssist-AI/1.0 (threat-intel feed)"})
        r.raise_for_status()
        value = parse(r.text)
        _feeds[name] = (now, value)
        return value
    except Exception:
        if cached:
            return cached[1]
        raise


def parse_tor_list(text: str) -> frozenset[str]:
    return frozenset(line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#"))


def parse_spamhaus_drop(text: str) -> list[tuple[ipaddress.IPv4Network, str]]:
    nets = []
    for line in text.splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if "cidr" in row:
            nets.append((ipaddress.ip_network(row["cidr"], strict=False), row.get("sblid", "")))
    return nets


def tor_exit(ip: str, _key: str, client: httpx.Client) -> dict[str, Any]:
    exits = _feed("tor", TOR_LIST_URL, parse_tor_list, client)
    if ip in exits:
        return _result("Tor exit list", "success", "suspicious", None,
                       "Tor exit node: the real source is hidden behind the Tor network", {"tor_exit": True})
    return _result("Tor exit list", "success", "unknown", None, f"Not a Tor exit node ({len(exits)} exits checked)",
                   {"tor_exit": False})


def spamhaus_drop(ip: str, _key: str, client: httpx.Client) -> dict[str, Any]:
    nets = _feed("spamhaus", SPAMHAUS_DROP_URL, parse_spamhaus_drop, client)
    addr = ipaddress.ip_address(ip)
    for net, sbl in nets:
        if addr.version == net.version and addr in net:
            return _result("Spamhaus DROP", "success", "malicious", None,
                           f"In {net}: a network run by or hijacked for cybercrime ({sbl})", {"network": str(net), "sbl": sbl})
    return _result("Spamhaus DROP", "success", "unknown", None, "Not on the Spamhaus DROP list", {"listed": False})


# Free community blocklists (one IP per line, no key). Each entry:
# name -> (url, verdict when listed, what a listing means)
IP_BLOCKLISTS: dict[str, tuple[str, str, str]] = {
    "blocklist.de SSH": ("https://lists.blocklist.de/lists/ssh.txt", "malicious",
                         "reported attacking SSH logins in the last 48 hours"),
    "CINS Army": ("https://cinsscore.com/list/ci-badguys.txt", "suspicious",
                  "on the CINS Army list of IPs with poor reputation across sensors"),
    "Emerging Threats": ("https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "malicious",
                         "a known compromised host (Proofpoint Emerging Threats)"),
    "Feodo Tracker": ("https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "malicious",
                      "a botnet command-and-control server (abuse.ch Feodo Tracker)"),
}


def parse_ip_list(text: str) -> frozenset[str]:
    out = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            out.add(str(ipaddress.ip_address(line)))
        except ValueError:
            continue
    return frozenset(out)


def blocklist(name: str, ip: str, client: httpx.Client) -> dict[str, Any]:
    url, verdict, meaning = IP_BLOCKLISTS[name]
    listed = _feed(name, url, parse_ip_list, client)
    if ip in listed:
        return _result(name, "success", verdict, None, f"Listed: {meaning}", {"listed": True, "list_size": len(listed)})
    return _result(name, "success", "unknown", None, f"Not listed ({len(listed):,} IPs checked)",
                   {"listed": False, "list_size": len(listed)})


# ---------------------------------------------------------------- orchestration
def local_ip_context(ip: str) -> dict[str, Any]:
    kind = ip_kind(ip)
    text = {
        "public": "Publicly routable address (external source).",
        "private": "RFC 1918 / private address (internal source).",
        "documentation": "RFC 5737 documentation range – used by SOCAssist demo data; not a real host.",
        "loopback": "Loopback address (local).",
        "reserved": "Reserved / special-purpose address.",
        "invalid": "Not a valid IP address.",
    }[kind]
    return _result("Local IP analysis", "local", "unknown", None, text, {"ip_kind": kind})


# (name, API-key setting, lookup, indicator types, works without a key)
def _providers(ioc_type: str, value: str):
    return [
        ("AbuseIPDB", "ti.abuseipdb_api_key", lambda k, c: abuseipdb(value, k, c), {"ip"}, False),
        ("VirusTotal", "ti.virustotal_api_key", lambda k, c: virustotal(ioc_type, value, k, c), {"ip", "domain", "hash", "url"}, False),
        # GreyNoise needs its free Community key: unauthenticated answers say "not observed" for every IP.
        ("GreyNoise", "ti.greynoise_api_key", lambda k, c: greynoise(value, k, c), {"ip"}, False),
        ("IPinfo", "ti.ipinfo_token", lambda k, c: ipinfo(value, k, c), {"ip"}, True),
        ("Tor exit list", None, lambda k, c: tor_exit(value, k, c), {"ip"}, True),
        ("Spamhaus DROP", None, lambda k, c: spamhaus_drop(value, k, c), {"ip"}, True),
        *[(name, None, (lambda n: lambda k, c: blocklist(n, value, c))(name), {"ip"}, True) for name in IP_BLOCKLISTS],
        ("Shodan", "ti.shodan_api_key", lambda k, c: shodan(value, k, c), {"ip"}, False),
        ("AlienVault OTX", "ti.otx_api_key", lambda k, c: otx(ioc_type, value, k, c), {"ip", "domain", "hash", "url"}, False),
    ]


def enrich_indicator(ioc_type: str, value: str, cfg: dict[str, Any],
                     client: httpx.Client | None = None) -> list[dict[str, Any]]:
    demo = bool(cfg.get("app.demo_mode"))
    free = bool(cfg.get("ti.free_feeds", True))
    results: list[dict[str, Any]] = []
    if ioc_type == "ip":
        results.append(local_ip_context(value))
        if ip_kind(value) in ("private", "loopback", "reserved", "invalid"):
            return results  # internal addresses are never sent to external services
    if ioc_type not in ("ip", "domain", "hash", "url"):
        return results
    documentation = ioc_type == "ip" and ip_kind(value) == "documentation"

    cache = get_cache()
    own_client = client is None
    client = client or httpx.Client(timeout=TIMEOUT, follow_redirects=True)
    try:
        for name, key_name, fn, types, keyless in _providers(ioc_type, value):
            if ioc_type not in types:
                continue
            key = (cfg.get(key_name) or "") if key_name else ""
            usable = bool(key) or (keyless and free)
            # Documentation-range demo IPs are never sent to real services.
            if usable and not documentation:
                ck = f"ti:{name}:{ioc_type}:{value}"
                cached = cache.get(ck)
                if cached:
                    cached["data"] = {**cached.get("data", {}), "cached": True}
                    results.append(cached)
                    continue
                try:
                    res = fn(key, client)
                    cache.set(ck, res, ttl=6 * 3600)
                except Exception as exc:
                    res = _result(name, "error", summary=f"{name} lookup failed: {str(exc)[:200]}")
                results.append(res)
                continue
            sim = simulated(name, ioc_type, value) if demo else None
            if sim:
                results.append(sim)
            elif not documentation:
                reason = "API key not configured" if not keyless else "free sources are disabled in Settings"
                results.append(_result(name, "not_configured", summary=f"{name}: {reason}; not queried."))
    finally:
        if own_client:
            client.close()
    return results


def geolocate(ip: str, cfg: dict[str, Any], client: httpx.Client | None = None) -> dict[str, Any] | None:
    """Location of a public IP via IPinfo (cached). None when unavailable."""
    if ip_kind(ip) != "public" or not (cfg.get("ti.ipinfo_token") or cfg.get("ti.free_feeds", True)):
        return None
    ck = f"ti:IPinfo:ip:{ip}"
    res = get_cache().get(ck)
    if not res:
        own = client is None
        client = client or httpx.Client(timeout=TIMEOUT)
        try:
            res = ipinfo(ip, cfg.get("ti.ipinfo_token") or "", client)
            get_cache().set(ck, res, ttl=6 * 3600)
        except Exception:
            return None
        finally:
            if own:
                client.close()
    d = res.get("data", {})
    return d if d.get("lat") is not None else None


def provider_status(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    free = bool(cfg.get("ti.free_feeds", True))
    out = [{"provider": n, "configured": bool(cfg.get(k)), "mode": "API key" if cfg.get(k) else "not configured"}
           for n, k in (("VirusTotal", "ti.virustotal_api_key"), ("AbuseIPDB", "ti.abuseipdb_api_key"), ("GreyNoise", "ti.greynoise_api_key"),
                        ("Shodan", "ti.shodan_api_key"), ("AlienVault OTX", "ti.otx_api_key"))]
    for n, k in (("IPinfo", "ti.ipinfo_token"),):
        out.append({"provider": n, "configured": bool(cfg.get(k)) or free,
                    "mode": "API key" if cfg.get(k) else ("free tier" if free else "disabled")})
    for n in ("Tor exit list", "Spamhaus DROP", *IP_BLOCKLISTS):
        out.append({"provider": n, "configured": free, "mode": "free public list" if free else "disabled"})
    return out
