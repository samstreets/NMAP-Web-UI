"""Request-scoped helpers: auth context, CSRF, current user, rendering."""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import Depends, HTTPException, Request
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from scanner_common.config import get_settings
from scanner_common.models import SESSION_ACTIVE, SESSION_PENDING, User

from .database import get_db
from .security import hmac_hex

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
STATIC_DIR = Path(__file__).parent / "static"


@lru_cache
def static_version() -> str:
    """Content hash of the static files, added to their URLs so browsers and CDNs (e.g. Cloudflare)
    never serve a stale app.js after an upgrade."""
    h = hashlib.sha256()
    for p in sorted(STATIC_DIR.glob("*")):
        if p.is_file():
            h.update(p.name.encode() + b"\0" + p.read_bytes())
    return h.hexdigest()[:12]

NOTICES = {
    "pw_changed": "Password changed.",
    "codes_regenerated": "New recovery codes generated.",
    "logged_out_all": "All other sessions have been logged out.",
    "exit_saved": "Exit saved.",
    "exit_deleted": "Exit deleted.",
    "user_created": "User created.",
    "user_updated": "User updated.",
    "user_deleted": "User deleted.",
    "scan_cancelled": "Cancellation requested.",
    "setup_done": "Admin account created. Log in to set up two-factor authentication.",
    "must_change_pw": "You must choose a new password before continuing.",
    "totp_reset": "Two-factor authentication and passkeys were reset; the user must enrol again on next login.",
    "passkey_added": "Passkey added. You can now log in with it straight away.",
    "passkey_removed": "Passkey removed.",
    "passkey_nojs": "Adding a passkey needs JavaScript, and the page's script did not run. Reload the page (Ctrl+F5 / Cmd+Shift+R) and try again.",
}


@dataclass
class AuthContext:
    session_id: int
    user_id: int
    stage: str
    csrf_token: str


class Redirect(Exception):
    def __init__(self, url: str):
        self.url = url


def auth_ctx(request: Request) -> AuthContext | None:
    return getattr(request.state, "auth", None)


def csrf_token(request: Request) -> str:
    ctx = auth_ctx(request)
    if ctx is not None:
        return ctx.csrf_token
    pre = getattr(request.state, "pre_csrf", "") or ""
    return hmac_hex(pre, "csrf-pre") if pre else ""


def _origin_ok(request: Request) -> bool:
    origin = request.headers.get("origin")
    if not origin:
        ref = request.headers.get("referer")
        if not ref:
            return True  # non-browser clients; token check still applies
        p = urlparse(ref)
        origin = f"{p.scheme}://{p.netloc}"
    origin = origin.rstrip("/")
    if origin == "null":
        return False
    if origin in get_settings().allowed_origin_list():
        return True
    host = request.headers.get("host", "")
    return urlparse(origin).netloc.lower() == host.lower()


async def csrf_protect(request: Request) -> None:
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    if not _origin_ok(request):
        raise HTTPException(status_code=403, detail="Cross-origin request blocked.")
    supplied = request.headers.get("x-csrf-token")
    if not supplied:
        ctype = request.headers.get("content-type", "")
        if ctype.startswith("application/x-www-form-urlencoded") or ctype.startswith("multipart/form-data"):
            form = await request.form()
            val = form.get("csrf_token")
            supplied = val if isinstance(val, str) else None
    if not supplied:
        raise HTTPException(status_code=403, detail="Missing CSRF token. Reload the page and try again.")
    candidates = []
    ctx = auth_ctx(request)
    if ctx is not None:
        candidates.append(ctx.csrf_token)
    pre = getattr(request.state, "pre_csrf", "")
    if pre:
        candidates.append(hmac_hex(pre, "csrf-pre"))
    if not any(hmac.compare_digest(supplied.encode(), c.encode()) for c in candidates):
        raise HTTPException(status_code=403, detail="Invalid CSRF token. Reload the page and try again.")


def _load_user(request: Request, db: Session, stage: str) -> User:
    ctx = auth_ctx(request)
    if ctx is None or ctx.stage != stage:
        raise Redirect("/login")
    user = db.get(User, ctx.user_id)
    if user is None or not user.is_active:
        raise Redirect("/login")
    return user


def pending_user(request: Request, db: Session = Depends(get_db)) -> User:
    return _load_user(request, db, SESSION_PENDING)


def current_user_allow_pw_change(request: Request, db: Session = Depends(get_db)) -> User:
    return _load_user(request, db, SESSION_ACTIVE)


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    user = _load_user(request, db, SESSION_ACTIVE)
    if user.must_change_password:
        raise Redirect("/account/password?notice=must_change_pw")
    return user


def require_admin(user: User = Depends(current_user)) -> User:
    if not user.is_admin:
        raise HTTPException(status_code=403, detail="Admins only.")
    return user


def render(request: Request, template: str, status_code: int = 200, **ctx: Any):
    notice = request.query_params.get("notice")
    base = {
        "csrf_token": csrf_token(request),
        "notice": NOTICES.get(notice or ""),
        "current_user": getattr(request.state, "user_view", None),
        "settings": get_settings(),
        "static_version": static_version(),
    }
    base.update(ctx)
    return templates.TemplateResponse(request, template, base, status_code=status_code)
