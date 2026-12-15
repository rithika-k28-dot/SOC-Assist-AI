import json

import httpx

from app.integrations.wazuh import WazuhClient
from app.services.alert_ingestion import normalize_wazuh_alert, parse_auth_line, parse_upload, severity_from_level
from app.services.ioc_extraction import extract_iocs, ip_kind

WAZUH_ALERT = {
    "timestamp": "2026-01-15T10:00:00.000+0000",
    "rule": {"level": 5, "description": "sshd: authentication failed.", "id": "5716",
             "groups": ["syslog", "sshd", "authentication_failed"], "mitre": {"id": ["T1110.001"]}},
    "agent": {"id": "001", "name": "web-01", "ip": "10.0.0.10"},
    "id": "1736935200.1234",
    "full_log": "Jan 15 10:00:00 web-01 sshd[123]: Failed password for root from 203.0.113.7 port 50022 ssh2",
    "predecoder": {"program_name": "sshd", "hostname": "web-01"},
    "data": {"srcip": "203.0.113.7", "dstuser": "root", "srcport": "50022"},
}


def test_parse_auth_lines():
    assert parse_auth_line("sshd[1]: Failed password for invalid user admin from 1.2.3.4 port 22 ssh2")["outcome"] == "invalid_user"
    p = parse_auth_line("sshd[1]: Accepted publickey for bob from 10.0.0.1 port 5000 ssh2")
    assert p == {"outcome": "success", "user": "bob", "ip": "10.0.0.1", "port": 5000, "method": "publickey"}
    assert parse_auth_line("sshd[1]: Invalid user test from 1.2.3.4 port 1")["user"] == "test"
    assert parse_auth_line("kernel: something unrelated") is None


def test_normalize_wazuh_alert():
    n = normalize_wazuh_alert(WAZUH_ALERT, source="wazuh")
    assert n.fields["severity"] == "medium" and n.fields["src_ip"] == "203.0.113.7"
    assert n.fields["mitre_ids"] == ["T1110.001"] and n.fields["is_auth_related"]
    assert n.auth_event["outcome"] == "failure" and n.auth_event["username"] == "root"
    assert n.auth_event["src_port"] == 50022 and n.auth_event["target_system"] == "web-01"


def test_normalize_windows_logon_failure():
    doc = {"timestamp": "2026-01-15T10:00:00Z", "rule": {"level": 5, "id": "60122", "description": "Logon failure",
                                                         "groups": ["windows", "win_authentication_failed"]},
           "agent": {"name": "dc-01"},
           "data": {"win": {"system": {"eventID": "4625"}, "eventdata": {"targetUserName": "jsmith", "ipAddress": "10.1.1.1"}}}}
    n = normalize_wazuh_alert(doc, source="upload")
    assert n.auth_event["outcome"] == "failure" and n.auth_event["username"] == "jsmith" and n.auth_event["service"] == "windows"


def test_severity_mapping():
    assert [severity_from_level(x) for x in (3, 5, 10, 12)] == ["low", "medium", "high", "critical"]


def test_parse_upload_formats():
    assert len(parse_upload(json.dumps([WAZUH_ALERT, WAZUH_ALERT]).encode(), "a.json")) == 2
    ndjson = (json.dumps(WAZUH_ALERT) + "\n" + json.dumps(WAZUH_ALERT)).encode()
    assert len(parse_upload(ndjson, "alerts.json")) == 2
    syslog = b"Jan 16 09:00:07 db-02 sshd[4100]: Failed password for postgres from 203.0.113.99 port 40000 ssh2\nnoise line\n"
    docs = parse_upload(syslog, "auth.log")
    assert len(docs) == 1 and docs[0]["agent"]["name"] == "db-02" and docs[0]["rule"]["id"] == "5716"
    hits = {"hits": {"hits": [{"_id": "x", "_source": WAZUH_ALERT}]}}
    assert len(parse_upload(json.dumps(hits).encode(), "search.json")) == 1


def test_ioc_extraction_and_ip_kind():
    n = normalize_wazuh_alert(WAZUH_ALERT, source="wazuh")
    iocs = extract_iocs([{**n.fields, "event_time": "x"}], [n.auth_event])
    types = {(i["type"], i["value"]) for i in iocs}
    assert ("ip", "203.0.113.7") in types and ("user", "root") in types and ("host", "web-01") in types
    assert ip_kind("203.0.113.7") == "documentation" and ip_kind("10.0.0.1") == "private" and ip_kind("8.8.8.8") == "public"


def _wazuh_transport():
    def handler(request: httpx.Request) -> httpx.Response:
        p = request.url.path
        if p == "/security/user/authenticate":
            return httpx.Response(200, json={"data": {"token": "jwt"}})
        if p == "/" and request.url.port == 55000:
            return httpx.Response(200, json={"data": {"api_version": "4.9.0", "hostname": "wazuh-manager"}})
        if p == "/agents":
            return httpx.Response(200, json={"data": {"total_affected_items": 3}})
        if p == "/" and request.url.port == 9200:
            return httpx.Response(200, json={"cluster_name": "wazuh-cluster", "version": {"number": "2.13.0"}})
        if p.endswith("/_count"):
            return httpx.Response(200, json={"count": 42})
        if p.endswith("/_search"):
            body = json.loads(request.content)
            assert body["query"]["bool"]["filter"][0]["range"]["timestamp"]["gte"]
            if body.get("search_after"):
                return httpx.Response(200, json={"hits": {"hits": []}})
            return httpx.Response(200, json={"hits": {"hits": [{"_id": "a1", "_source": WAZUH_ALERT, "sort": [1, "a1"]}]}})
        return httpx.Response(404)
    return httpx.MockTransport(handler)


CFG = {"wazuh.api_url": "https://wazuh:55000", "wazuh.api_user": "wazuh", "wazuh.api_password": "pw",
       "wazuh.indexer_url": "https://wazuh:9200", "wazuh.indexer_user": "admin", "wazuh.indexer_password": "pw"}


def test_wazuh_connection_and_fetch():
    client = WazuhClient(CFG, transport=_wazuh_transport())
    status = client.test_connection()
    assert status["connected"] and status["api"]["version"] == "4.9.0" and status["indexer"]["alert_count"] == 42
    alerts = client.fetch_alerts(hours=24, limit=10)
    assert len(alerts) == 1 and alerts[0]["rule"]["id"] == "5716"


def test_wazuh_auth_failure_is_reported_not_connected():
    t = httpx.MockTransport(lambda r: httpx.Response(401))
    status = WazuhClient(CFG, transport=t).test_connection()
    assert not status["connected"] and status["api"]["status"] == "error"


def test_wazuh_not_configured():
    s = WazuhClient({}).test_connection()
    assert s["configured"] is False and s["connected"] is False
