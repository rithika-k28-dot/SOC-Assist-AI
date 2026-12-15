"""Demo mode: seed users and load clearly-labelled simulated authentication alerts."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import hash_password
from app.models import Alert, User
from app.services.alert_ingestion import parse_timestamp, store_alerts

DEMO_USERS = [
    ("admin@socassist.local", "SOC Administrator", "admin", "Admin@12345"),
    ("manager@socassist.local", "Morgan Lee (SOC Manager)", "soc_manager", "Manager@12345"),
    ("tier1@socassist.local", "Alex Kim (Tier 1 Analyst)", "tier1_analyst", "Analyst@12345"),
    ("tier2@socassist.local", "Sam Patel (Tier 2 Analyst)", "tier2_analyst", "Analyst@12345"),
    ("engineer@socassist.local", "Jordan Diaz (Security Engineer)", "security_engineer", "Engineer@12345"),
]


def seed_users(db: Session) -> int:
    created = 0
    for email, name, role, pw in DEMO_USERS:
        if not db.query(User).filter_by(email=email).first():
            db.add(User(email=email, full_name=name, role=role, hashed_password=hash_password(pw)))
            created += 1
    db.commit()
    return created


def demo_file() -> Path:
    return Path(get_settings().sample_data_dir) / "demo_wazuh_alerts.json"


def load_demo_alerts(db: Session, replace: bool = False) -> dict[str, Any]:
    path = demo_file()
    if not path.exists():
        raise FileNotFoundError(f"Demo data file not found: {path}")
    docs: list[dict[str, Any]] = json.loads(path.read_text(encoding="utf-8"))
    removed = 0
    if replace:
        for a in db.query(Alert).filter(Alert.source == "demo", Alert.case_id.is_(None)).all():
            db.delete(a)
            removed += 1
        db.commit()
    # Shift timestamps so the newest simulated event is a few minutes old.
    times = [parse_timestamp(d["timestamp"]) for d in docs]
    shift = (datetime.now(timezone.utc) - timedelta(minutes=3)) - max(times)
    for d, t in zip(docs, times):
        d["timestamp"] = (t + shift).isoformat()
        d["_simulated"] = True
    result = store_alerts(db, docs, source="demo", simulated=True)
    result["removed"] = removed
    result["notice"] = "All demo alerts are SIMULATED (RFC 5737 documentation IP ranges) and labelled as such."
    return result
