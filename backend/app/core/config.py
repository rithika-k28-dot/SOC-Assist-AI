"""Application configuration loaded from environment variables / .env."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(str(ROOT_DIR / ".env"), ".env"), env_file_encoding="utf-8", extra="ignore"
    )

    app_name: str = "SOCAssist AI"
    environment: str = "development"
    secret_key: str = "change-me-in-production-please-use-a-long-random-string"
    access_token_expire_minutes: int = 480
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:8080"

    database_url: str = "postgresql+psycopg://socassist:socassist@localhost:5432/socassist"
    redis_url: str = "redis://localhost:6379/0"

    # Storage
    data_dir: Path = ROOT_DIR / "data"
    sample_data_dir: Path = ROOT_DIR / "sample_data"
    knowledge_base_dir: Path = ROOT_DIR / "knowledge_base"
    mitre_stix_path: Path | None = None
    mitre_stix_url: str = (
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
        "enterprise-attack/enterprise-attack.json"
    )

    # Ollama
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.1"
    ollama_fallback_model: str = ""
    ollama_embed_model: str = "nomic-embed-text"
    ollama_num_ctx: int = 4096
    ollama_keep_alive: str = "10m"
    ollama_timeout_seconds: int = 300

    # Wazuh (optional; can also be configured from the Settings page)
    wazuh_api_url: str = ""
    wazuh_api_user: str = ""
    wazuh_api_password: str = ""
    wazuh_indexer_url: str = ""
    wazuh_indexer_user: str = ""
    wazuh_indexer_password: str = ""
    wazuh_verify_ssl: bool = False

    # Threat intelligence (optional)
    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""
    shodan_api_key: str = ""
    otx_api_key: str = ""
    greynoise_api_key: str = ""
    ipinfo_token: str = ""
    threat_intel_free_feeds: bool = True

    # Behaviour
    demo_mode: bool = False
    seed_demo_data: bool = True
    index_knowledge_on_startup: bool = True
    live_worker_enabled: bool = True
    syslog_port: int = 5514

    @property
    def chroma_dir(self) -> Path:
        return self.data_dir / "chroma"

    @property
    def upload_dir(self) -> Path:
        return self.data_dir / "uploads"

    @property
    def report_dir(self) -> Path:
        return self.data_dir / "reports"

    @property
    def resolved_mitre_path(self) -> Path:
        return self.mitre_stix_path or (self.data_dir / "mitre" / "enterprise-attack.json")


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    for d in (s.data_dir, s.chroma_dir, s.upload_dir, s.report_dir, s.data_dir / "mitre"):
        Path(d).mkdir(parents=True, exist_ok=True)
    return s
