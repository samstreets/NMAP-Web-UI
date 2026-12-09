"""Setup, login (password -> TOTP -> session), enrolment, logout."""
from __future__ import annotations

import hmac
import re

from fastapi import APIRouter, Body, Depends, Form, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from sqlalchemy.orm import Session

from scanner_common.models import ROLE_ADMIN, SESSION_ACTIVE, SESSION_PENDING, KeyValue, LoginAttempt, User, UserSession, utcnow

from ..directexit import ensure_direct_exit
from .. import passkeys, ratelimit, totp
from ..audit import audit
from ..database import get_db
from ..deps import Redirect, auth_ctx, csrf_protect, pending_user, render
from ..security import client_ip, dummy_verify, hash_password, needs_rehash, password_problems, sha256_hex, verify_password
from ..sessions import clear_cookie, cookie_name, create_session, revoke, set_cookie

router = APIRouter(dependencies=[Depends(csrf_protect)])

USERNAME_RE = re.compile(r"^[a-z0-9_.-]{3,32}$")
MAX_TOTP_TRIES_PER_PENDING = 5


def normalize_username(raw: str) -> str:
    return (raw or "").strip().lower()


def create_user(db: Session, username: str, password: str, role: str, *, must_change: bool = False) -> User:
    username = normalize_username(username)
    if not USERNAME_RE.match(username):
        raise ValueError("Username must be 3-32 characters: a-z, 0-9, '.', '_' or '-'.")
    if db.query(User).filter(User.username == username).first():
        raise ValueError("That username is taken.")
    problems = password_problems(password, username)
    if problems:
        raise ValueError(" ".join(problems))
    user = User(username=username, password_hash=hash_password(password), role=role, must_change_password=must_change)
    db.add(user)
    db.flush()
    if role == ROLE_ADMIN:
        ensure_direct_exit(db)
    return user


def _users_exist(db: Session) -> bool:
    return db.query(User.id).first() is not None


# ---------------------------------------------------------------------------- setup


@router.get("/setup")
def setup_form(request: Request, db: Session = Depends(get_db)):
    if _users_exist(db):
        raise Redirect("/login")
    return render(request, "auth/setup.html")


@router.post("/setup")
def setup_submit(
    request: Request,
    setup_token: str = Form(...),
    username: str = Form(...),
    password: str = Form(...),
    password2: str = Form(...),
    db: Session = Depends(get_db),
):
    if _users_exist(db):
        raise Redirect("/login")
    ip = client_ip(request)
    wait = ratelimit.seconds_until_allowed(db, "__setup__", ip)
    if wait:
        return render(request, "auth/setup.html", status_code=429, error=f"Too many attempts. Try again in {wait}s.")
    kv = db.get(KeyValue, "setup_token_sha256")
    if kv is None or not hmac.compare_digest(kv.value, sha256_hex(setup_token.strip())):
        ratelimit.record_attempt(db, "setup", "__setup__", ip, False)
        audit(db, "setup.failure", actor_name=username[:64], ip=ip)
        db.commit()
        return render(request, "auth/setup.html", status_code=403, error="Invalid setup token (see the web container log).")
    if password != password2:
        return render(request, "auth/setup.html", status_code=400, error="Passwords do not match.", username=username)
    try:
        user = create_user(db, username, password, ROLE_ADMIN)
    except ValueError as exc:
        return render(request, "auth/setup.html", status_code=400, error=str(exc), username=username)
    db.delete(kv)
    audit(db, "user.created", actor=user, ip=ip, target_type="user", target_id=user.id, detail={"role": ROLE_ADMIN, "via": "setup"})
    db.commit()
    return RedirectResponse("/login?notice=setup_done", status_code=303)


# ---------------------------------------------------------------------------- login


@router.get("/")
def index(request: Request, db: Session = Depends(get_db)):
    ctx = auth_ctx(request)
    if ctx and ctx.stage == SESSION_ACTIVE:
        return RedirectResponse("/scans", status_code=303)
    if not _users_exist(db):
        return RedirectResponse("/setup", status_code=303)
    return RedirectResponse("/login", status_code=303)


@router.get("/login")
def login_form(request: Request, db: Session = Depends(get_db)):
    ctx = auth_ctx(request)
    if ctx and ctx.stage == SESSION_ACTIVE:
        return RedirectResponse("/scans", status_code=303)
    if not _users_exist(db):
        return RedirectResponse("/setup", status_code=303)
    return render(request, "auth/login.html")


@router.post("/login")
def login_submit(request: Request, username: str = Form(...), password: str = Form(...), db: Session = Depends(get_db)):
    ip = client_ip(request)
    uname = normalize_username(username)[:64]
    wait = ratelimit.seconds_until_allowed(db, uname, ip)
    if wait:
        audit(db, "login.throttled", actor_name=uname, ip=ip)
        db.commit()
        return render(request, "auth/login.html", status_code=429, error=f"Too many failed attempts. Try again in {wait} seconds.", username=uname)

    user = db.query(User).filter(User.username == uname).one_or_none()
    ok = False
    if user is None:
        dummy_verify()
    else:
        ok = verify_password(user.password_hash, password)
    if not ok or user is None or not user.is_active:
        ratelimit.record_attempt(db, "password", uname, ip, False)
        audit(db, "login.failure", actor_name=uname, ip=ip, detail={"stage": "password", "reason": "disabled" if (ok and user and not user.is_active) else "bad_credentials"})
        db.commit()
        return render(request, "auth/login.html", status_code=401, error="Invalid username or password.", username=uname)

    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    # NOTE: no "success" attempt is recorded here; only a completed login (after 2FA) resets the
    # failure counters, so knowing the password does not reset TOTP throttling.
    _revoke_current(db, request)
    sess, token = create_session(db, user, request, SESSION_PENDING)
    audit(db, "login.password_ok", actor=user, ip=ip)
    db.commit()
    dest = "/login/2fa" if user.totp_enabled else "/login/enroll"
    resp = RedirectResponse(dest, status_code=303)
    set_cookie(resp, cookie_name(), token)
    return resp


# ---------------------------------------------------------------------------- passkey login


def _json_error(message: str, status: int) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status)


@router.post("/login/passkey/options")
def passkey_login_options(request: Request, db: Session = Depends(get_db)) -> Response:
    ip = client_ip(request)
    wait = ratelimit.seconds_until_allowed(db, "", ip)
    if wait:
        return _json_error(f"Too many failed attempts. Try again in {wait} seconds.", 429)
    options = passkeys.login_options(db, request)
    db.commit()
    return Response(options, media_type="application/json")


@router.post("/login/passkey")
def passkey_login(request: Request, credential: dict = Body(..., embed=True), db: Session = Depends(get_db)) -> Response:
    """A verified passkey (possession + biometric/PIN) is a complete login: no password or TOTP step."""
    ip = client_ip(request)
    wait = ratelimit.seconds_until_allowed(db, "", ip)
    if wait:
        audit(db, "login.throttled", ip=ip, detail={"stage": "passkey"})
        db.commit()
        return _json_error(f"Too many failed attempts. Try again in {wait} seconds.", 429)
    try:
        user, pk = passkeys.authenticate(db, request, credential)
    except passkeys.PasskeyError as exc:
        ratelimit.record_attempt(db, "passkey", "", ip, False)
        audit(db, "login.failure", ip=ip, detail={"stage": "passkey", "reason": str(exc)})
        db.commit()
        return _json_error(str(exc), 401)
    if not user.is_active:
        ratelimit.record_attempt(db, "passkey", user.username, ip, False)
        audit(db, "login.failure", actor=user, ip=ip, detail={"stage": "passkey", "reason": "disabled"})
        db.commit()
        return _json_error("This account is disabled.", 401)
    ratelimit.record_attempt(db, "passkey", user.username, ip, True)
    audit(db, "login.success", actor=user, ip=ip, detail={"method": "passkey", "passkey_id": pk.id, "passkey": pk.name})
    _, token = _promote(db, request, user)
    db.commit()
    resp = JSONResponse({"redirect": "/scans"})
    set_cookie(resp, cookie_name(), token)
    return resp


def _revoke_current(db: Session, request: Request) -> None:
    ctx = auth_ctx(request)
    if ctx:
        s = db.get(UserSession, ctx.session_id)
        if s:
            revoke(db, s)


def _promote(db: Session, request: Request, user: User) -> tuple[UserSession, str]:
    """Replace the pending session with a fresh active one (new token: prevents fixation)."""
    _revoke_current(db, request)
    sess, token = create_session(db, user, request, SESSION_ACTIVE)
    user.last_login_at = utcnow()
    return sess, token


@router.get("/login/2fa")
def twofa_form(request: Request, user: User = Depends(pending_user)):
    if not user.totp_enabled:
        raise Redirect("/login/enroll")
    return render(request, "auth/twofa.html")


@router.post("/login/2fa")
def twofa_submit(request: Request, code: str = Form(...), user: User = Depends(pending_user), db: Session = Depends(get_db)):
    if not user.totp_enabled:
        raise Redirect("/login/enroll")
    ip = client_ip(request)
    wait = ratelimit.seconds_until_allowed(db, user.username, ip)
    if wait:
        audit(db, "login.throttled", actor=user, ip=ip, detail={"stage": "totp"})
        db.commit()
        return render(request, "auth/twofa.html", status_code=429, error=f"Too many failed attempts. Try again in {wait} seconds.")

    code = (code or "").strip()
    method = "recovery_code" if re.search(r"[A-Za-z-]", code) else "totp"
    if method == "totp":
        ok = totp.verify_totp(db, user, code)
    else:
        ok = totp.use_recovery_code(db, user, code)

    if not ok:
        ratelimit.record_attempt(db, "totp", user.username, ip, False)
        audit(db, "login.failure", actor=user, ip=ip, detail={"stage": method})
        # cap attempts per pending session; after that the password must be entered again
        ctx = auth_ctx(request)
        fails = (
            db.query(LoginAttempt)
            .filter(LoginAttempt.username == user.username, LoginAttempt.kind == "totp", LoginAttempt.success.is_(False))
            .filter(LoginAttempt.at >= db.get(UserSession, ctx.session_id).created_at)
            .count()
        )
        if fails >= MAX_TOTP_TRIES_PER_PENDING:
            _revoke_current(db, request)
            db.commit()
            resp = render(request, "auth/login.html", status_code=401, error="Too many invalid codes. Please log in again.")
            clear_cookie(resp, cookie_name())
            return resp
        db.commit()
        return render(request, "auth/twofa.html", status_code=401, error="Invalid code.")

    ratelimit.record_attempt(db, "totp", user.username, ip, True)
    if method == "recovery_code":
        audit(db, "2fa.recovery_code_used", actor=user, ip=ip, detail={"remaining": totp.remaining_recovery_codes(db, user)})
    audit(db, "login.success", actor=user, ip=ip, detail={"method": method})
    _, token = _promote(db, request, user)
    db.commit()
    resp = RedirectResponse("/scans", status_code=303)
    set_cookie(resp, cookie_name(), token)
    return resp


@router.get("/login/enroll")
def enroll_form(request: Request, user: User = Depends(pending_user), db: Session = Depends(get_db)):
    if user.totp_enabled:
        raise Redirect("/login/2fa")
    secret = totp.get_secret(user)
    if not secret:
        secret = totp.new_secret()
        totp.set_pending_secret(user, secret)
        db.commit()
    uri = totp.provisioning_uri(secret, user.username)
    return render(request, "auth/enroll.html", secret=secret, qr_svg=totp.qr_svg(uri), forced=True)


@router.post("/login/enroll")
def enroll_submit(request: Request, code: str = Form(...), user: User = Depends(pending_user), db: Session = Depends(get_db)):
    if user.totp_enabled:
        raise Redirect("/login/2fa")
    ip = client_ip(request)
    wait = ratelimit.seconds_until_allowed(db, user.username, ip)
    secret = totp.get_secret(user)
    if not secret:
        raise Redirect("/login/enroll")
    if wait or not totp.verify_totp(db, user, code):
        if not wait:
            ratelimit.record_attempt(db, "totp", user.username, ip, False)
            audit(db, "2fa.enrol_failure", actor=user, ip=ip)
        db.commit()
        uri = totp.provisioning_uri(secret, user.username)
        err = f"Too many failed attempts. Try again in {wait} seconds." if wait else "That code is not valid. Check your device's clock and try again."
        return render(request, "auth/enroll.html", status_code=429 if wait else 400, secret=secret, qr_svg=totp.qr_svg(uri), forced=True, error=err)

    user.totp_enabled = True
    codes = totp.generate_recovery_codes(db, user)
    ratelimit.record_attempt(db, "totp", user.username, ip, True)
    audit(db, "2fa.enabled", actor=user, ip=ip)
    audit(db, "login.success", actor=user, ip=ip, detail={"method": "totp_enrolment"})
    sess, token = _promote(db, request, user)
    db.commit()
    resp = render(request, "auth/recovery_codes.html", codes=codes, next_url="/scans", csrf_token=sess.csrf_token)
    set_cookie(resp, cookie_name(), token)
    return resp


@router.post("/logout")
def logout(request: Request, db: Session = Depends(get_db)):
    ctx = auth_ctx(request)
    if ctx:
        s = db.get(UserSession, ctx.session_id)
        if s:
            revoke(db, s)
            audit(db, "logout", actor=s.user, ip=client_ip(request))
        db.commit()
    resp = RedirectResponse("/login", status_code=303)
    clear_cookie(resp, cookie_name())
    return resp
