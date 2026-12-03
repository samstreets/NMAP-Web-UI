"""Server-side sessions: opaque random token in a cookie, SHA-256 of it in the DB."""
from __future__ import annotations

import datetime as dt

from fastapi import Request, Response
from sqlalchemy.orm import Session

from scanner_common.config import get_settings
from scanner_common.models import SESSION_ACTIVE, SESSION_PENDING, User, UserSession, utcnow

from .security import client_ip, new_token, sha256_hex

PRE_CSRF_COOKIE_SECURE = "__Host-mes_pre"
PRE_CSRF_COOKIE = "mes_pre"


def cookie_name() -> str:
    return "__Host-mes_session" if get_settings().cookie_secure else "mes_session"


def pre_cookie_name() -> str:
    return PRE_CSRF_COOKIE_SECURE if get_settings().cookie_secure else PRE_CSRF_COOKIE


def set_cookie(response: Response, name: str, value: str) -> None:
    response.set_cookie(
        name, value, httponly=True, samesite="lax", secure=get_settings().cookie_secure, path="/"
    )


def clear_cookie(response: Response, name: str) -> None:
    response.delete_cookie(name, path="/", secure=get_settings().cookie_secure, httponly=True, samesite="lax")


def create_session(db: Session, user: User, request: Request, stage: str) -> tuple[UserSession, str]:
    s = get_settings()
    token = new_token()
    now = utcnow()
    if stage == SESSION_PENDING:
        expires = now + dt.timedelta(minutes=s.pending_2fa_minutes)
    else:
        expires = now + dt.timedelta(hours=s.session_absolute_hours)
    sess = UserSession(
        user_id=user.id,
        token_hash=sha256_hex(token),
        csrf_token=new_token(24),
        stage=stage,
        created_at=now,
        last_seen_at=now,
        expires_at=expires,
        ip=client_ip(request)[:64],
        user_agent=(request.headers.get("user-agent") or "")[:255],
    )
    db.add(sess)
    db.flush()
    return sess, token


def load_session(db: Session, token: str | None) -> UserSession | None:
    if not token or len(token) > 128:
        return None
    sess = db.query(UserSession).filter(UserSession.token_hash == sha256_hex(token)).one_or_none()
    if sess is None or not session_valid(sess):
        return None
    if not sess.user.is_active:
        return None
    return sess


def session_valid(sess: UserSession, now: dt.datetime | None = None) -> bool:
    s = get_settings()
    now = now or utcnow()
    if sess.revoked_at is not None or now >= sess.expires_at:
        return False
    if sess.stage == SESSION_ACTIVE and now - sess.last_seen_at > dt.timedelta(minutes=s.session_idle_minutes):
        return False
    return True


def touch(db: Session, sess: UserSession) -> None:
    now = utcnow()
    if now - sess.last_seen_at > dt.timedelta(seconds=30):
        sess.last_seen_at = now
        db.commit()


def revoke(db: Session, sess: UserSession) -> None:
    sess.revoked_at = utcnow()
    db.flush()


def revoke_all(db: Session, user_id: int, except_id: int | None = None) -> int:
    q = db.query(UserSession).filter(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
    if except_id is not None:
        q = q.filter(UserSession.id != except_id)
    n = q.update({UserSession.revoked_at: utcnow()}, synchronize_session=False)
    db.flush()
    return n


def active_sessions(db: Session, user_id: int) -> list[UserSession]:
    rows = (
        db.query(UserSession)
        .filter(UserSession.user_id == user_id, UserSession.revoked_at.is_(None), UserSession.stage == SESSION_ACTIVE)
        .order_by(UserSession.last_seen_at.desc())
        .all()
    )
    return [r for r in rows if session_valid(r)]


def prune_expired(db: Session) -> None:
    cutoff = utcnow() - dt.timedelta(days=7)
    db.query(UserSession).filter(UserSession.expires_at < cutoff).delete()
