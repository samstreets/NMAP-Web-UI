"""Database access for the worker (job queue, events, results)."""
from __future__ import annotations

import datetime as dt
import json
import logging

from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from scanner_common.crypto import decrypt_json
from scanner_common.diff import answers_everything
from scanner_common.db import session_scope
from scanner_common.models import (
    JOB_CANCELLED,
    JOB_DONE,
    JOB_FAILED,
    JOB_FINAL,
    JOB_QUEUED,
    JOB_RUNNING,
    JOB_SCAN,
    JOB_WAITING,
    LOOKUP_DONE,
    LOOKUP_FAILED,
    LOOKUP_QUEUED,
    LOOKUP_RUNNING,
    Exit,
    IpLookup,
    JobEvent,
    PortResult,
    Scan,
    ScanJob,
    utcnow,
)
from scanner_common.nmapxml import PortInfo
from scanner_common.redact import redact
from scanner_common.scanstatus import refresh_scan_status
from scanner_common.validators import ValidationError, format_port_ranges, parse_port_list

log = logging.getLogger("worker.store")


class Store:
    def __init__(self, factory: sessionmaker[Session], worker_id: str):
        self.factory = factory
        self.worker_id = worker_id

    def release_stage2(self) -> int:
        """Release stage-2 jobs whose scan's stage-1 (Direct) job has finished. Returns jobs changed."""
        n = 0
        with session_scope(self.factory) as db:
            waiting = db.query(ScanJob).filter(ScanJob.status == JOB_WAITING).order_by(ScanJob.id).all()
            by_scan: dict[int, list[ScanJob]] = {}
            for j in waiting:
                by_scan.setdefault(j.scan_id or 0, []).append(j)
            for scan_id, jobs in by_scan.items():
                scan = db.get(Scan, scan_id) if scan_id else None
                stage1 = (db.query(ScanJob).filter(ScanJob.scan_id == scan_id, ScanJob.stage == 1).all()
                          if scan is not None else [])
                if scan is not None and not scan.cancel_requested and any(s.status not in JOB_FINAL for s in stage1):
                    continue  # stage 1 still running
                now = utcnow()
                status, error, ports = JOB_CANCELLED, "", ""
                if scan is None or scan.cancel_requested:
                    error = "scan was cancelled before stage 2 started"
                elif not any(s.status == JOB_DONE for s in stage1):
                    status = JOB_CANCELLED
                    error = "stage 1 (Direct / full-scan exits) did not finish, so there is no port list to check through this exit"
                else:
                    ports = stage2_port_list(stage1, scan.stage2_extra_ports)
                    if ports:
                        status = JOB_QUEUED
                    else:
                        status = JOB_DONE
                for j in jobs:
                    j.status = status
                    if status == JOB_QUEUED:
                        j.port_override = ports
                        db.add(JobEvent(job_id=j.id, scan_id=scan_id, kind="log",
                                        message=f"stage 1 finished; checking TCP ports {ports}"[:1000]))
                    elif status == JOB_DONE:
                        j.port_override = ""
                        j.progress = 100.0
                        j.finished_at = now
                        j.warnings = "stage 1 found no open TCP ports and no extra ports were given; nothing to check."
                    else:
                        j.error = error
                        j.finished_at = now
                    n += 1
                db.flush()
                if scan is not None:
                    refresh_scan_status(db, scan_id)
        return n

    def claim_next(self) -> int | None:
        """Atomically move the oldest queued job (tests first) to running and return its id."""
        try:
            self.release_stage2()
        except Exception:  # noqa: BLE001 - never stop claiming because of a release problem
            log.exception("releasing stage-2 jobs failed")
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
                if job.port_override:
                    # stage 2 of a two-stage scan: only the TCP ports stage 1 found open (+ extras)
                    d["scan"].update(port_preset="custom", custom_ports=job.port_override, udp=False)
                    d["stage2"] = True
                    d["stage2_udp_skipped"] = bool(s.udp)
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
        if job_id and status in JOB_FINAL:
            try:
                self.release_stage2()
            except Exception:  # noqa: BLE001
                log.exception("releasing stage-2 jobs failed")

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

    # ------------------------------------------------------------------ IP lookups

    def claim_lookup(self) -> tuple[int, str] | None:
        """Atomically move the oldest queued IP lookup to running; returns (id, ip)."""
        with session_scope(self.factory) as db:
            row = db.execute(
                text(
                    "UPDATE ip_lookups SET status=:running, claimed_by=:w, started_at=:now "
                    "WHERE id = (SELECT id FROM ip_lookups WHERE status=:queued ORDER BY id LIMIT 1) "
                    "AND status=:queued RETURNING id, ip"
                ),
                {"running": LOOKUP_RUNNING, "queued": LOOKUP_QUEUED, "w": self.worker_id, "now": utcnow()},
            ).first()
            return (int(row.id), str(row.ip)) if row is not None else None

    def finish_lookup(self, lookup_id: int, *, result: dict | None = None, error: str = "") -> None:
        with session_scope(self.factory) as db:
            lk = db.get(IpLookup, lookup_id)
            if lk is None:
                return
            lk.status = LOOKUP_FAILED if error and not result else LOOKUP_DONE
            lk.result_json = json.dumps(result or {})
            lk.error = redact(error)[:2000]
            lk.finished_at = utcnow()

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
            # IP lookups interrupted by a restart
            for lk in db.query(IpLookup).filter(IpLookup.status == LOOKUP_RUNNING).all():
                lk.status = LOOKUP_FAILED
                lk.error = "worker restarted while this lookup was running; look the address up again"
                lk.finished_at = utcnow()
        self.release_stage2()
        return n


def stage2_port_list(stage1_jobs: list[ScanJob], extra_ports: str) -> str:
    """Open TCP ports found by the finished stage-1 jobs, plus the extra ports, in nmap -p syntax.

    Stage-1 jobs that look like they answer every port (a TCP-proxying VPN) are ignored.
    """
    ports: set[int] = set()
    for j in stage1_jobs:
        if j.status != JOB_DONE:
            continue
        found = {p.port for p in j.ports if p.proto == "tcp" and p.state == "open"}
        try:
            extraports = json.loads(j.summary_json or "{}").get("extraports", [])
        except (ValueError, AttributeError):
            extraports = []
        if answers_everything(len(found), extraports):
            log.warning("job %s answers every port; not using its ports for stage 2", j.id)
            continue
        ports |= found
    ranges = [(p, p) for p in sorted(ports)]
    if extra_ports and extra_ports.strip():
        try:
            ranges += parse_port_list(extra_ports, max_items=10_000)
        except ValidationError:
            log.warning("ignoring invalid stage-2 extra ports %r", extra_ports)
    if not ranges:
        return ""
    # merge overlapping/adjacent ranges
    ranges.sort()
    merged: list[list[int]] = []
    for lo, hi in ranges:
        if merged and lo <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], hi)
        else:
            merged.append([lo, hi])
    return format_port_ranges([(lo, hi) for lo, hi in merged])
