"""Test configuration: isolated SQLite DB, temp data dir, no external services."""
from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

TMP = Path(tempfile.mkdtemp(prefix="socassist-test-"))
FIXTURES = Path(__file__).parent / "fixtures"

os.environ.update({
    "DATABASE_URL": f"sqlite:///{(TMP / 'test.db').as_posix()}",
    "REDIS_URL": "redis://127.0.0.1:1/0",           # unreachable -> in-memory cache fallback
    "OLLAMA_BASE_URL": "http://127.0.0.1:9",          # unreachable -> rule-based fallback
    "DATA_DIR": str(TMP),
    "MITRE_STIX_PATH": str(FIXTURES / "mini-attack.json"),
    "INDEX_KNOWLEDGE_ON_STARTUP": "false",
    "DEMO_MODE": "true",
    "SEED_DEMO_DATA": "true",
    "LIVE_WORKER_ENABLED": "false",
    "THREAT_INTEL_FREE_FEEDS": "false",               # tests never call real intel services
    "SYSLOG_PORT": "0",
    "SECRET_KEY": "test-secret-key-for-unit-tests-only-0123456789",
    "VIRUSTOTAL_API_KEY": "", "ABUSEIPDB_API_KEY": "", "SHODAN_API_KEY": "", "OTX_API_KEY": "",
    "WAZUH_API_URL": "", "WAZUH_INDEXER_URL": "",
})
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest  # noqa: E402


@pytest.fixture(scope="session")
def client():
    from fastapi.testclient import TestClient

    from app.main import _bootstrap_knowledge, app

    with TestClient(app) as c:
        _bootstrap_knowledge()  # load the mini ATT&CK fixture synchronously
        yield c


@pytest.fixture(scope="session")
def token(client):
    r = client.post("/api/auth/login", data={"username": "tier1@socassist.local", "password": "Analyst@12345"})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


@pytest.fixture(scope="session")
def auth(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="session")
def admin_auth(client):
    r = client.post("/api/auth/login", data={"username": "admin@socassist.local", "password": "Admin@12345"})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def load_fixture(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))
