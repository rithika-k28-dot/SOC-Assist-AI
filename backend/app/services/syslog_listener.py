"""Syslog receiver (RFC 3164 / RFC 5424, UDP and TCP) for real authentication logs.

Lets servers, firewalls and rsyslog forwarders send logs straight to SOCAssist. There is no
authentication in syslog, so the port is published on localhost only unless you change it.
"""
from __future__ import annotations

import logging
import queue
import re
import socketserver
import threading
import time
from datetime import datetime, timezone
from typing import Any

from app.core.database import SessionLocal
from app.services.alert_ingestion import parse_auth_line, store_alerts_ex, syslog_line_to_alert

log = logging.getLogger(__name__)
PRI_RE = re.compile(r"^<\d{1,3}>")
RFC5424_RE = re.compile(r"^1 (\S+) (\S+) (\S+) (\S+) \S+ (?:-|\[.*?\]) ?(.*)$", re.S)
# sshd repeats one failed attempt across these lines; "Failed password" is the one we count.
NOISE = ("pam_unix(sshd:auth)", "Connection closed by authenticating user", "Disconnected from authenticating user")
DEDUPE_SECONDS = 10.0

stats: dict[str, Any] = {"listening": False, "port": None, "received": 0, "auth_lines": 0, "last_received": None}
_lines: queue.Queue[tuple[str, str]] = queue.Queue(maxsize=20000)
_recent: dict[tuple, float] = {}


def normalize_line(raw: str) -> str:
    line = PRI_RE.sub("", raw.strip())
    m = RFC5424_RE.match(line)
    if m:
        ts, host, app, pid, msg = m.groups()
        return f"{ts} {host} {app}[{pid if pid != '-' else 0}]: {msg}"
    return line


def is_duplicate(line: str, host: str, now: float) -> bool:
    """'Invalid user x from ip port p' and 'Failed password for invalid user x ...' are one attempt."""
    parsed = parse_auth_line(line)
    if not parsed or parsed["outcome"] == "success":
        return False
    key = (host, parsed["ip"], parsed["user"], parsed["port"])
    for k, t in list(_recent.items()):
        if now - t > DEDUPE_SECONDS:
            del _recent[k]
    seen = key in _recent
    _recent[key] = now
    return seen


def line_to_doc(raw: str, peer: str, now: float | None = None) -> dict[str, Any] | None:
    line = normalize_line(raw)
    if not line or any(n in line for n in NOISE):
        return None
    doc = syslog_line_to_alert(line, default_host=peer)
    if doc is None or is_duplicate(line, doc["agent"]["name"], now if now is not None else time.monotonic()):
        return None
    # Receipt time: classic syslog lines have no year or timezone.
    doc["timestamp"] = datetime.now(timezone.utc).isoformat()
    doc["location"] = f"syslog:{peer}"
    return doc


def _enqueue(data: bytes, peer: str) -> None:
    stats["received"] += 1
    stats["last_received"] = datetime.now(timezone.utc).isoformat()
    try:
        _lines.put_nowait((data.decode("utf-8", errors="replace"), peer))
    except queue.Full:
        log.warning("Syslog queue full; dropping message")


class _UDP(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        _enqueue(self.request[0], self.client_address[0])


class _TCP(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        for raw in self.rfile:
            _enqueue(raw, self.client_address[0])


class _UDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True


class _TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _writer(on_ingest) -> None:
    while True:
        batch = [_lines.get()]
        time.sleep(0.5)  # small batches: one DB transaction per burst
        while not _lines.empty() and len(batch) < 500:
            batch.append(_lines.get_nowait())
        docs = [d for d in (line_to_doc(raw, peer) for raw, peer in batch) if d]
        if not docs:
            continue
        stats["auth_lines"] += len(docs)
        db = SessionLocal()
        try:
            _, alerts = store_alerts_ex(db, docs, source="syslog")
            on_ingest(db, alerts)
        except Exception:
            log.exception("Failed to store syslog batch")
        finally:
            db.close()


def start(port: int, on_ingest) -> None:
    if not port:
        return
    try:
        servers = [_UDPServer(("0.0.0.0", port), _UDP), _TCPServer(("0.0.0.0", port), _TCP)]
    except OSError as exc:
        log.error("Syslog listener could not bind port %s: %s", port, exc)
        return
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True, name=f"syslog-{type(s).__name__}").start()
    threading.Thread(target=_writer, args=(on_ingest,), daemon=True, name="syslog-writer").start()
    stats.update(listening=True, port=port)
    log.info("Syslog listener on UDP/TCP %s", port)
