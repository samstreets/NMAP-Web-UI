"""FastAPI application factory."""
from __future__ import annotations

import logging
import sys
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool

from scanner_common.config import get_settings
from scanner_common.models import KeyValue, User
from scanner_common.crypto import check_key

from .directexit import ensure_direct_exit
from scanner_common.redact import setup_logging

from . import database
from .deps import AuthContext, Redirect, render
from .security import new_token, sha256_hex
from .sessions import cookie_name, load_session, pre_cookie_name, set_cookie, touch

log = logging.getLogger("web")

CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)

SETUP_TOKEN_KEY = "setup_token_sha256"


def ensure_setup_token() -> str | None:
    """If there are no users yet, create (and log) a one-time setup token. Returns it if created."""
    db = database.session_factory()()
    try:
        if db.query(User).count() > 0:
            db.query(KeyValue).filter(KeyValue.key == SETUP_TOKEN_KEY).delete()
            ensure_direct_exit(db)  # existing installs get the built-in Direct exit once
            db.commit()
            return None
        token = new_token(18)
        kv = db.get(KeyValue, SETUP_TOKEN_KEY)
        if kv is None:
            db.add(KeyValue(key=SETUP_TOKEN_KEY, value=sha256_hex(token)))
        else:
            kv.value = sha256_hex(token)
        db.commit()
        return token
    finally:
        db.close()


def _load_auth(token: str):
    db = database.session_factory()()
    try:
        sess = load_session(db, token)
        if sess is None:
            return None, None
        touch(db, sess)
        user = sess.user
        ctx = AuthContext(session_id=sess.id, user_id=user.id, stage=sess.stage, csrf_token=sess.csrf_token)
        view = {"username": user.username, "role": user.role, "is_admin": user.is_admin, "stage": sess.stage}
        return ctx, view
    finally:
        db.close()


def create_app(*, init_database: bool = True) -> FastAPI:
    settings = get_settings()
    if len(settings.session_secret) < 32:
        raise RuntimeError("SESSION_SECRET must be set to at least 32 random characters")
    check_key()  # refuse to start with a bad APP_ENCRYPTION_KEY

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        token = ensure_setup_token()
        if token:
            # Printed directly (not via logging) because the log redaction filter would hide it.
            bar = "=" * 72
            print(f"{bar}\nNo users exist yet. Open /setup and enter this one-time setup code:\n\n    {token}\n\n"
                  f"(or run: make create-admin). The code changes on every restart until an admin exists.\n{bar}",
                  file=sys.stderr, flush=True)
        yield

    if init_database:
        setup_logging(settings.log_level)
        database.init_db(settings.database_url)

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")

    @app.middleware("http")
    async def auth_and_headers(request: Request, call_next):
        request.state.auth = None
        request.state.user_view = None
        token = request.cookies.get(cookie_name())
        if token:
            ctx, view = await run_in_threadpool(_load_auth, token)
            request.state.auth = ctx
            request.state.user_view = view
        pre = request.cookies.get(pre_cookie_name())
        new_pre = None
        if not pre or len(pre) > 100:
            pre = new_pre = new_token(24)
        request.state.pre_csrf = pre

        response: Response = await call_next(request)

        if new_pre:
            set_cookie(response, pre_cookie_name(), new_pre)
        h = response.headers
        h.setdefault("Content-Security-Policy", CSP)
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("Referrer-Policy", "same-origin")  # "no-referrer" makes browsers send Origin: null on POST
        h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
        h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        h.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        if settings.cookie_secure:
            h.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if not request.url.path.startswith("/static/"):
            h.setdefault("Cache-Control", "no-store")
        return response

    @app.exception_handler(Redirect)
    async def _redirect(request: Request, exc: Redirect):
        if request.headers.get("hx-request"):
            return Response(status_code=204, headers={"HX-Redirect": exc.url})
        return RedirectResponse(exc.url, status_code=303)

    @app.exception_handler(HTTPException)
    async def _http_exc(request: Request, exc: HTTPException):
        detail = exc.detail if isinstance(exc.detail, str) else "Error"
        if request.headers.get("hx-request"):
            return HTMLResponse(f'<div class="error">{_esc(detail)}</div>', status_code=exc.status_code)
        if request.headers.get("accept", "").startswith("application/json"):
            return PlainTextResponse(detail, status_code=exc.status_code)
        return render(request, "error.html", status_code=exc.status_code, message=detail, status=exc.status_code)

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError):
        # never echo submitted values (they may contain secrets)
        fields = sorted({".".join(str(p) for p in e.get("loc", [])[1:]) for e in exc.errors()})
        msg = "Invalid or missing form fields: " + ", ".join(f for f in fields if f)
        return render(request, "error.html", status_code=422, message=msg, status=422)

    from .routers import account, admin, auth, exits, lookups, scans

    for r in (auth.router, account.router, admin.router, exits.router, scans.router, lookups.router):
        app.include_router(r)

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return PlainTextResponse("ok")

    return app


def _esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
