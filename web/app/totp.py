"""TOTP (RFC 6238) with replay protection, plus single-use recovery codes."""
from __future__ import annotations

import hmac
import io
import re
import secrets
import time

import pyotp
import qrcode
import qrcode.image.svg
from sqlalchemy import or_, update
from sqlalchemy.orm import Session

from scanner_common.crypto import decrypt_str, encrypt_str
from scanner_common.models import RecoveryCode, User, utcnow

from .security import hmac_hex

ISSUER = "Multi-Exit Scanner"
STEP = 30
WINDOW = 1  # accept codes from the previous/next time step (clock drift)
RECOVERY_CODE_COUNT = 10
_RECOVERY_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"


def new_secret() -> str:
    return pyotp.random_base32(length=32)


def provisioning_uri(secret: str, username: str) -> str:
    return pyotp.TOTP(secret, interval=STEP).provisioning_uri(name=username, issuer_name=ISSUER)


def qr_svg(data: str) -> str:
    img = qrcode.make(data, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    buf = io.BytesIO()
    img.save(buf)
    svg = buf.getvalue().decode()
    return re.sub(r"^<\?xml[^>]*>\s*", "", svg)


def set_pending_secret(user: User, secret: str) -> None:
    user.totp_secret_enc = encrypt_str(secret)
    user.totp_enabled = False
    user.totp_last_step = None


def get_secret(user: User) -> str | None:
    return decrypt_str(user.totp_secret_enc) if user.totp_secret_enc else None


def _normalize_code(code: str) -> str:
    return re.sub(r"\s+", "", code or "")


def matching_step(secret: str, code: str, now: float | None = None) -> int | None:
    """Return the time step the code is valid for (within the window), or None."""
    code = _normalize_code(code)
    if not re.fullmatch(r"\d{6}", code):
        return None
    totp = pyotp.TOTP(secret, interval=STEP)
    now = time.time() if now is None else now
    current = int(now // STEP)
    match = None
    for step in range(current - WINDOW, current + WINDOW + 1):
        if hmac.compare_digest(totp.generate_otp(step), code):
            match = step  # keep looping: constant-ish time
    return match


def verify_totp(db: Session, user: User, code: str, now: float | None = None) -> bool:
    """Verify a TOTP code and atomically record its step so it cannot be replayed."""
    secret = get_secret(user)
    if not secret:
        return False
    step = matching_step(secret, code, now)
    if step is None:
        return False
    # Atomic compare-and-set: only one request can claim a given (or later) step.
    res = db.execute(
        update(User)
        .where(User.id == user.id)
        .where(or_(User.totp_last_step.is_(None), User.totp_last_step < step))
        .values(totp_last_step=step)
    )
    db.flush()
    if res.rowcount != 1:
        return False
    user.totp_last_step = step
    return True


def _hash_recovery(code: str) -> str:
    return hmac_hex(code.replace("-", "").lower(), "recovery-code")


def generate_recovery_codes(db: Session, user: User) -> list[str]:
    """Replace all recovery codes for the user; returns the plaintext codes (shown once)."""
    db.query(RecoveryCode).filter(RecoveryCode.user_id == user.id).delete()
    codes = []
    for _ in range(RECOVERY_CODE_COUNT):
        raw = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(12))
        code = f"{raw[:4]}-{raw[4:8]}-{raw[8:]}"
        codes.append(code)
        db.add(RecoveryCode(user_id=user.id, code_hash=_hash_recovery(code)))
    db.flush()
    return codes


def use_recovery_code(db: Session, user: User, code: str) -> bool:
    code = _normalize_code(code)
    if not re.fullmatch(r"[A-Za-z0-9-]{12,16}", code):
        return False
    h = _hash_recovery(code)
    rows = db.query(RecoveryCode).filter(RecoveryCode.user_id == user.id, RecoveryCode.used_at.is_(None)).all()
    target = None
    for rc in rows:
        if hmac.compare_digest(rc.code_hash, h):
            target = rc
    if target is None:
        return False
    res = db.execute(
        update(RecoveryCode).where(RecoveryCode.id == target.id, RecoveryCode.used_at.is_(None)).values(used_at=utcnow())
    )
    db.flush()
    return res.rowcount == 1


def remaining_recovery_codes(db: Session, user: User) -> int:
    return db.query(RecoveryCode).filter(RecoveryCode.user_id == user.id, RecoveryCode.used_at.is_(None)).count()
