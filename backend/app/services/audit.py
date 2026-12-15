from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.core.events import publish
from app.models import AuditLog, User


def audit(
    db: Session,
    actor: User | None,
    action: str,
    entity_type: str,
    entity_id: Any = None,
    details: dict[str, Any] | None = None,
    commit: bool = True,
) -> AuditLog:
    entry = AuditLog(
        actor_id=actor.id if actor else None,
        actor_email=actor.email if actor else "system",
        action=action,
        entity_type=entity_type,
        entity_id=str(entity_id) if entity_id is not None else None,
        details=details or {},
    )
    db.add(entry)
    if commit:
        db.commit()
    publish("activity", {"action": action, "entity_type": entity_type,
                         "entity_id": str(entity_id) if entity_id is not None else None,
                         "actor": entry.actor_email})
    return entry
