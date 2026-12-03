"""Database access for the worker (job queue, events, results)."""
from __future__ import annotations

import datetime as dt
import json
import logging

from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from scanner_common.crypto import decrypt_json
from scanner_common.db import session_scope
from scanner_common.models import (
    JOB_CANCELLED,
    JOB_FAILED,
    JOB_QUEUED,
    JOB_RUNNING,
    JOB_SCAN,
    Exit,
    JobEvent,
    PortResult,
    Scan,
    ScanJob,
    utcnow,
)
from scanner_common.nmapxml import PortInfo
from scanner_common.redact import redact
from scanner_common.scanstatus import refresh_scan_status

log = logging.getLogger("worker.store")


class Store:
    def __init__(self, factory: sessionmaker[Session], worker_id: str):
        self.factory = factory
        self.worker_id = worker_id

    def claim_next(self) -> int | None:
        """Atomically move the oldest queued job (tests first) to running and return its id."""
        with session_scope(self.factory) as db:
            row = db.execute(
                text(
                    "UPDATE scan_jobs SET status=:running, claimed_by=:w, started_at=:now, heartbeat_at=:now "
                    "WHERE id = (SELECT id FROM scan_jobs WHERE status=:queued "
                    "ORDER BY CASE kind WHEN 'test' THEN 0 ELSE 1 END, id LIMIT 1) AND status=:queued RETURNING id, scan_id"
                ),
                {"running": JOB_RUNNING, "queued": JOB_QUEUED, "w": self.worker_id, "now": utcnow()},
            ).first()
            if row is None:
                return None
            if row.scan_id:
                refresh_scan_status(db, row.scan_id)
            return int(row.id)

    def load_job(self, job_id: int) -> dict:
        with session_scope(self.factory) as db:
            job = db.get(ScanJob, job_id)
            assert job is not None
            d = {"id": job.id, "kind": job.kind, "scan_id": job.scan_id, "exit_id": job.exit_id, "timeout_s": job.timeout_s,
                 "exit": None, "scan": None}
            ex = db.get(Exit, job.exit_id) if job.exit_id else None
            if ex is not None:
                d["exit"] = {"id": ex.id, "name": ex.name, "type": ex.type, "config": decrypt_json(ex.config_enc)}
            if job.scan_id:
                s = db.get(Scan, job.scan_id)
                d["scan"] = {"target": s.target_ip, "port_preset": s.port_preset, "custom_ports": s.custom_ports, "timing": s.timing,
                             "service_detection": s.service_detection, "udp": s.udp, "cancel_requested": s.cancel_requested}
            return d

    def heartbeat(self, job_id: int) -> bool:
        """Update the heartbeat; returns True if cancellation was requested."""
        with session_scope(self.factory) as db:
            job = db.get(ScanJob, job_id)
            if job is None:
                return True
            job.heartbeat_at = utcnow()
            cancel = job.cancel_requested
            if job.scan_id:
                scan = db.get(Scan, job.scan_id)
                cancel = cancel or bool(scan and scan.cancel_requested)
            if job.exit_id is None and job.kind == JOB_SCAN:
                cancel = True  # exit was deleted
            return cancel

    def event(self, job_id: int, scan_id: int | None, message: str, kind: str = "log") -> None:
        with session_scope(self.factory) as db:
            db.add(JobEvent(job_id=job_id, scan_id=scan_id, kind=kind, message=redact(message)[:1000]))

    def progress(self, job_id: int, pct: float) -> None:
        with session_scope(self.factory) as db:
            job = db.get(ScanJob, job_id)
            if job is not None:
                job.progress = max(0.0, min(100.0, pct))

    def set_fields(self, job_id: int, **fields) -> None:
        with session_scope(self.factory) as db:
            job = db.get(ScanJob, job_id)
            if job is not None:
                for k, v in fields.items():
                    setattr(job, k, v)

    def finish(self, job_id: int, status: str, *, error: str = "", warnings: list[str] | None = None,
               ports: list[PortInfo] | None = None, summary: dict | None = None) -> None:
        with session_scope(self.factory) as db:
            job = db.get(ScanJob, job_id)
            if job is None:
                return
            job.status = status
            job.error = redact(error)[:2000]
            if warnings:
                job.warnings = "\n".join(redact(w)[:300] for w in warnings)
            if summary is not None:
                job.summary_json = json.dumps(summary)
            if status == "done":
                job.progress = 100.0
            job.finished_at = utcnow()
            seen: set[tuple[str, int]] = set()
            for p in ports or []:
                if (p.proto, p.port) in seen:
                    continue
                seen.add((p.proto, p.port))
                db.add(PortResult(job_id=job.id, proto=p.proto, port=p.port, state=p.state, reason=p.reason[:64],
                                  service=p.service[:64], product=p.product[:128], version=p.version[:128], extrainfo=p.extrainfo[:255]))
            db.flush()
            if job.scan_id:
                refresh_scan_status(db, job.scan_id)

    def record_exit_test(self, exit_id: int | None, *, ok: bool, ip: str = "", country: str = "", country_code: str = "",
                         asn: str = "", same_as_host: bool | None = None, error: str = "") -> None:
        if exit_id is None:
            return
        with session_scope(self.factory) as db:
            ex = db.get(Exit, exit_id)
            if ex is None:
                return
            ex.last_test_at = utcnow()
            ex.last_test_ok = ok
            ex.last_test_ip = ip or None
            ex.last_test_country = country or None
            ex.last_test_country_code = country_code or None
            ex.last_test_asn = asn or None
            ex.last_test_same_as_host = same_as_host
            ex.last_test_error = redact(error)[:1000] or None

    def recover_stale(self, stale_after_s: int = 120) -> int:
        """On startup: fail jobs this worker (or a dead worker) left running."""
        cutoff = utcnow() - dt.timedelta(seconds=stale_after_s)
        with session_scope(self.factory) as db:
            jobs = db.query(ScanJob).filter(ScanJob.status == JOB_RUNNING).all()
            n = 0
            for j in jobs:
                if j.claimed_by == self.worker_id or j.heartbeat_at is None or j.heartbeat_at < cutoff:
                    j.status = JOB_FAILED
                    j.error = "worker restarted while this job was running; namespaces were cleaned up. Start a new scan."
                    j.finished_at = utcnow()
                    n += 1
                    db.flush()
                    if j.scan_id:
                        refresh_scan_status(db, j.scan_id)
            # jobs of scans cancelled while queued
            for j in db.query(ScanJob).filter(ScanJob.status == JOB_QUEUED, ScanJob.cancel_requested.is_(True)).all():
                j.status = JOB_CANCELLED
                j.finished_at = utcnow()
                db.flush()
                if j.scan_id:
                    refresh_scan_status(db, j.scan_id)
            return n
