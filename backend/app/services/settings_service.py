"""Runtime configuration stored in the database (overrides .env defaults).

Secrets are encrypted at rest with a key derived from SECRET_KEY and are never
returned to the browser: the public view only exposes whether a secret is set
and its last four characters.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import decrypt_secret, encrypt_secret, mask_secret
from app.models import AppSetting


@dataclass(frozen=True)
class SettingDef:
    key: str
    group: str
    label: str
    kind: str  # str | int | bool | float | secret
    default: Any
    help: str = ""


def _defs() -> list[SettingDef]:
    s = get_settings()
    return [
        # Wazuh
        SettingDef("wazuh.api_url", "wazuh", "Wazuh Server API URL", "str", s.wazuh_api_url,
                   "e.g. https://wazuh-manager:55000"),
        SettingDef("wazuh.api_user", "wazuh", "Wazuh API user", "str", s.wazuh_api_user),
        SettingDef("wazuh.api_password", "wazuh", "Wazuh API password", "secret", s.wazuh_api_password),
        SettingDef("wazuh.indexer_url", "wazuh", "Wazuh Indexer URL", "str", s.wazuh_indexer_url,
                   "OpenSearch endpoint that stores wazuh-alerts-*, e.g. https://wazuh-indexer:9200"),
        SettingDef("wazuh.indexer_user", "wazuh", "Wazuh Indexer user", "str", s.wazuh_indexer_user),
        SettingDef("wazuh.indexer_password", "wazuh", "Wazuh Indexer password", "secret", s.wazuh_indexer_password),
        SettingDef("wazuh.alert_index", "wazuh", "Alert index pattern", "str", "wazuh-alerts-*"),
        SettingDef("wazuh.verify_ssl", "wazuh", "Verify TLS certificates", "bool", s.wazuh_verify_ssl),
        # Ollama
        SettingDef("ollama.base_url", "ollama", "Ollama base URL", "str", s.ollama_base_url),
        SettingDef("ollama.model", "ollama", "Reasoning model", "str", s.ollama_model,
                   "Primary model for investigations and chat."),
        SettingDef("ollama.fallback_model", "ollama", "Fallback model", "str", s.ollama_fallback_model,
                   "Tried when the primary model is missing or returns invalid output, before the rule-based fallback. "
                   "Leave empty to disable."),
        SettingDef("ollama.embed_model", "ollama", "Embedding model", "str", s.ollama_embed_model),
        SettingDef("ollama.temperature", "ollama", "Temperature", "float", 0.1),
        SettingDef("ollama.num_ctx", "ollama", "Context window (tokens)", "int", s.ollama_num_ctx,
                   "Larger values need more VRAM. 4096 fits the evidence prompt."),
        SettingDef("ollama.keep_alive", "ollama", "Keep model loaded for", "str", s.ollama_keep_alive,
                   "How long Ollama keeps a model in GPU memory after use (e.g. 5m, 30m, 0 to unload immediately)."),
        SettingDef("ollama.enabled", "ollama", "Use LLM for analysis", "bool", True,
                   "When disabled, the rule-based fallback is used."),
        # Threat intel
        SettingDef("ti.virustotal_api_key", "threat_intel", "VirusTotal API key", "secret", s.virustotal_api_key),
        SettingDef("ti.abuseipdb_api_key", "threat_intel", "AbuseIPDB API key", "secret", s.abuseipdb_api_key),
        SettingDef("ti.shodan_api_key", "threat_intel", "Shodan API key", "secret", s.shodan_api_key),
        SettingDef("ti.otx_api_key", "threat_intel", "AlienVault OTX API key", "secret", s.otx_api_key),
        SettingDef("ti.greynoise_api_key", "threat_intel", "GreyNoise Community API key", "secret", s.greynoise_api_key,
                   "Free at greynoise.io. Tells you whether an IP is random internet scanning or targeted."),
        SettingDef("ti.ipinfo_token", "threat_intel", "IPinfo token (optional)", "secret", s.ipinfo_token,
                   "Location lookups for impossible-travel detection. A free token gives 50,000 a month."),
        SettingDef("ti.free_feeds", "threat_intel", "Use free public sources", "bool", s.threat_intel_free_feeds,
                   "Tor exit list, Spamhaus DROP, blocklist.de, CINS Army, Emerging Threats, Feodo Tracker and IPinfo, "
                   "with no key needed. Only public IPs are ever sent."),
        # Detection thresholds
        SettingDef("detection.window_minutes", "detection", "Detection time window (minutes)", "int", 10),
        SettingDef("detection.brute_force_threshold", "detection",
                   "Failed logins (same IP + account) within window to flag brute force", "int", 5),
        SettingDef("detection.spray_distinct_users", "detection",
                   "Distinct accounts from one IP within window to flag password spraying", "int", 4),
        SettingDef("detection.success_after_failures", "detection",
                   "Failures before a success (same IP or account) to flag possible compromise", "int", 3),
        SettingDef("detection.invalid_user_threshold", "detection",
                   "Invalid-user attempts from one IP to flag account enumeration", "int", 3),
        SettingDef("detection.lookback_hours", "detection", "Investigation lookback (hours)", "int", 24),
        # Live operations
        SettingDef("live.enabled", "live", "Live operations enabled", "bool", True,
                   "Continuously polls Wazuh and processes incoming events."),
        SettingDef("live.poll_seconds", "live", "Wazuh poll interval (seconds)", "int", 15),
        SettingDef("live.auth_only", "live", "Sync authentication alerts only", "bool", True),
        SettingDef("live.auto_triage", "live", "Auto-triage suspicious activity", "bool", True,
                   "Creates cases and runs investigations without analyst action. Never closes a case."),
        SettingDef("live.triage_window_minutes", "live", "Auto-triage window (minutes)", "int", 60),
        SettingDef("live.reinvestigate_minutes", "live", "Re-investigation cooldown (minutes)", "int", 30,
                   "New alerts re-run an investigation after this long. A worsening attack re-runs at once."),
        SettingDef("live.max_auto_investigations_per_hour", "live", "Max automatic investigations per hour", "int", 12,
                   "Protects the GPU during an alert storm."),
        SettingDef("live.ingest_token", "live", "Wazuh webhook ingest key", "secret", "",
                   "Authenticates real-time pushes to /api/ingest/wazuh."),
        SettingDef("notify.webhook_url", "live", "Notification webhook URL", "secret", "",
                   "Slack, Mattermost, Discord or any JSON webhook."),
        SettingDef("notify.min_risk", "live", "Notify at risk score", "int", 70),
        # Application
        SettingDef("app.demo_mode", "application", "Demo mode (simulated data and enrichment)", "bool", s.demo_mode,
                   "Allows loading labelled sample logs and simulated threat intel when no API keys are set."),
        SettingDef("app.organization", "application", "Organization name", "str", "SOCAssist Demo Org"),
        SettingDef("app.sync_hours", "application", "Default Wazuh sync window (hours)", "int", 24),
    ]


DEFS: dict[str, SettingDef] = {d.key: d for d in _defs()}


def _coerce(d: SettingDef, value: Any) -> Any:
    if value is None:
        return d.default
    if d.kind == "int":
        return int(value)
    if d.kind == "float":
        return float(value)
    if d.kind == "bool":
        if isinstance(value, str):
            return value.lower() in ("1", "true", "yes", "on")
        return bool(value)
    return str(value)


def get_config(db: Session) -> dict[str, Any]:
    """Effective configuration including decrypted secrets (server-side only)."""
    stored = {row.key: row for row in db.query(AppSetting).all()}
    cfg: dict[str, Any] = {}
    for key, d in DEFS.items():
        row = stored.get(key)
        if row is None:
            cfg[key] = d.default
        elif d.kind == "secret":
            cfg[key] = decrypt_secret(row.value) if row.value else ""
        else:
            cfg[key] = _coerce(d, row.value)
    return cfg


def public_settings(db: Session) -> list[dict[str, Any]]:
    cfg = get_config(db)
    out = []
    for key, d in DEFS.items():
        val = cfg[key]
        item: dict[str, Any] = {
            "key": key, "group": d.group, "label": d.label, "kind": d.kind, "help": d.help,
        }
        if d.kind == "secret":
            item["value"] = None
            item["is_set"] = bool(val)
            item["masked"] = mask_secret(val)
        else:
            item["value"] = val
        out.append(item)
    return out


def update_settings(db: Session, updates: dict[str, Any]) -> list[str]:
    changed: list[str] = []
    for key, value in updates.items():
        d = DEFS.get(key)
        if d is None:
            raise ValueError(f"Unknown setting: {key}")
        row = db.get(AppSetting, key)
        if d.kind == "secret":
            if value is None:
                continue  # untouched
            stored = encrypt_secret(str(value)) if str(value) else ""
        else:
            stored = _coerce(d, value)
        if row is None:
            row = AppSetting(key=key, value=stored, is_secret=d.kind == "secret")
            db.add(row)
        else:
            row.value = stored
        changed.append(key)
    db.commit()
    return changed
