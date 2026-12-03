"""Per-account and per-IP throttling with exponential backoff, persisted in the DB."""
from __future__ import annotations

import datetime as dt

from sqlalchemy.orm import Session

from scanner_common.config import get_settings
from scanner_common.models import LoginAttempt, utcnow


def _failures_since_success(db: Session, *, username: str | None = None, ip: str | None = None) -> tuple[int, dt.datetime | None]:
    s = get_settings()
    since = utcnow() - dt.timedelta(seconds=s.failure_window_seconds)
    q = db.query(LoginAttempt).filter(LoginAttempt.at >= since)
    if username is not None:
        q = q.filter(LoginAttempt.username == username)
    if ip is not None:
        q = q.filter(LoginAttempt.ip == ip)
    attempts = q.order_by(LoginAttempt.at.desc(), LoginAttempt.id.desc()).limit(500).all()
    count = 0
    last_fail = None
    for a in attempts:
        if a.success:
            break
        count += 1
        if last_fail is None:
            last_fail = a.at
    return count, last_fail


def _wait(count: int, threshold: int, last_fail: dt.datetime | None) -> int:
    if count < threshold or last_fail is None:
        return 0
    s = get_settings()
    delay = min(s.lockout_base_seconds * (2 ** (count - threshold)), s.lockout_cap_seconds)
    remaining = (last_fail + dt.timedelta(seconds=delay)) - utcnow()
    return max(0, int(remaining.total_seconds() + 0.999))


def seconds_until_allowed(db: Session, username: str, ip: str) -> int:
    """How long the caller must wait before another attempt for this account / from this IP."""
    s = get_settings()
    u_count, u_last = _failures_since_success(db, username=username.lower()) if username else (0, None)
    ip_count, ip_last = _failures_since_success(db, ip=ip) if ip else (0, None)
    return max(_wait(u_count, s.login_max_failures, u_last), _wait(ip_count, s.ip_max_failures, ip_last))


def record_attempt(db: Session, kind: str, username: str, ip: str, success: bool) -> None:
    db.add(LoginAttempt(kind=kind, username=(username or "").lower()[:64], ip=ip[:64], success=success))
    db.flush()


def is_locked(db: Session, username: str) -> bool:
    s = get_settings()
    c, last = _failures_since_success(db, username=username.lower())
    return _wait(c, s.login_max_failures, last) > 0


def prune(db: Session, older_than_days: int = 30) -> None:
    db.query(LoginAttempt).filter(LoginAttempt.at < utcnow() - dt.timedelta(days=older_than_days)).delete()
