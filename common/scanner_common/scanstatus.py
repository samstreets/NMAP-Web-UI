"""Derive a scan's overall status from its jobs (used by both web and worker)."""
from __future__ import annotations

from sqlalchemy.orm import Session

from .models import (
    JOB_CANCELLED,
    JOB_DONE,
    JOB_QUEUED,
    JOB_RUNNING,
    JOB_WAITING,
    SCAN_CANCELLED,
    SCAN_DONE,
    SCAN_FAILED,
    SCAN_PARTIAL,
    SCAN_QUEUED,
    SCAN_RUNNING,
    Scan,
    ScanJob,
    utcnow,
)

FINAL_SCAN_STATES = (SCAN_DONE, SCAN_PARTIAL, SCAN_FAILED, SCAN_CANCELLED)


def compute_status(job_statuses: list[str], cancel_requested: bool) -> str:
    if not job_statuses:
        return SCAN_FAILED
    if any(s == JOB_RUNNING for s in job_statuses):
        return SCAN_RUNNING
    pending = (JOB_QUEUED, JOB_WAITING)
    if any(s in pending for s in job_statuses):
        return SCAN_RUNNING if any(s not in pending for s in job_statuses) else SCAN_QUEUED
    done = sum(1 for s in job_statuses if s == JOB_DONE)
    if done == len(job_statuses):
        return SCAN_DONE
    if cancel_requested and all(s in (JOB_CANCELLED, JOB_DONE) for s in job_statuses):
        return SCAN_CANCELLED if done == 0 else SCAN_PARTIAL
    if done == 0:
        return SCAN_CANCELLED if all(s == JOB_CANCELLED for s in job_statuses) else SCAN_FAILED
    return SCAN_PARTIAL


def refresh_scan_status(db: Session, scan_id: int) -> str:
    scan = db.get(Scan, scan_id)
    if scan is None:
        return ""
    statuses = [s for (s,) in db.query(ScanJob.status).filter(ScanJob.scan_id == scan_id).all()]
    new = compute_status(statuses, scan.cancel_requested)
    if new != scan.status:
        scan.status = new
    if new in FINAL_SCAN_STATES and scan.finished_at is None:
        scan.finished_at = utcnow()
    db.flush()
    return new
