"""SOCAssist AI – FastAPI application entry point."""
from __future__ import annotations

import logging
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import (
    routes_alerts,
    routes_auth,
    routes_cases,
    routes_knowledge,
    routes_live,
    routes_reports,
    routes_system,
)
from app.core.config import get_settings
from app.core.database import Base, SessionLocal, engine
from app.models import InvestigationResult
from app.services import live_worker, mitre_service, rag_service, syslog_listener
from app.services.demo_data import seed_users

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("socassist")

BOOT_STATUS: dict[str, str] = {"mitre": "pending", "knowledge_base": "pending"}


def _bootstrap_knowledge() -> None:
    db = SessionLocal()
    try:
        BOOT_STATUS["mitre"] = "loading"
        r = mitre_service.load_into_db(db)
        BOOT_STATUS["mitre"] = f"ready ({db.query(mitre_service.MITRETechnique).count()} techniques)"
        log.info("MITRE ATT&CK: %s", r)
    except Exception as exc:
        BOOT_STATUS["mitre"] = f"error: {exc}"
        log.exception("MITRE ATT&CK load failed")
    try:
        if get_settings().index_knowledge_on_startup:
            BOOT_STATUS["knowledge_base"] = "indexing"
            r = rag_service.bootstrap_knowledge_base(db)
            BOOT_STATUS["knowledge_base"] = f"ready ({r['embedder']})"
            log.info("Knowledge base: %s", r)
        else:
            BOOT_STATUS["knowledge_base"] = "skipped"
    except Exception as exc:
        BOOT_STATUS["knowledge_base"] = f"error: {exc}"
        log.exception("Knowledge base bootstrap failed")
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    s = get_settings()
    if s.environment == "production" and s.secret_key.startswith("change-me"):
        raise RuntimeError("Refusing to start in production with the default SECRET_KEY")
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        if get_settings().seed_demo_data:
            seed_users(db)
        # Investigations interrupted by a restart can never finish: mark them failed.
        for inv in db.query(InvestigationResult).filter(InvestigationResult.status.in_(("queued", "running"))):
            inv.status, inv.error = "failed", "Interrupted by server restart"
        db.commit()
    finally:
        db.close()
    threading.Thread(target=_bootstrap_knowledge, daemon=True, name="bootstrap").start()
    if s.live_worker_enabled:
        live_worker.start()
        syslog_listener.start(s.syslog_port, live_worker.after_ingest)
    yield
    live_worker.stop()


app = FastAPI(title="SOCAssist AI", version="1.0.0", lifespan=lifespan,
              description="AI-powered context correlation & investigation assistant for SOC teams.")
app.add_middleware(CORSMiddleware, allow_origins=[o.strip() for o in get_settings().cors_origins.split(",")],
                   allow_credentials=True, allow_methods=["*"], allow_headers=["*"])

for r in (routes_auth, routes_alerts, routes_cases, routes_reports, routes_knowledge, routes_live, routes_system):
    app.include_router(r.router, prefix="/api")


@app.get("/api/bootstrap-status")
def bootstrap_status():
    return BOOT_STATUS
