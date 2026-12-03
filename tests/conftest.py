"""Shared fixtures. Environment is configured before any app module reads settings."""
from __future__ import annotations

import os
import re
import tempfile

from cryptography.fernet import Fernet

_tmp = tempfile.mkdtemp(prefix="mes-test-")
os.environ.update(
    {
        "APP_ENCRYPTION_KEY": Fernet.generate_key().decode(),
        "SESSION_SECRET": "test-session-secret-" + "x" * 40,
        "COOKIE_SECURE": "false",
        "DATABASE_URL": f"sqlite:///{_tmp}/test.db",
        "ARGON2_TIME_COST": "1",
        "ARGON2_MEMORY_COST": "8192",
        "ARGON2_PARALLELISM": "1",
        "ALLOW_PRIVATE": "false",
    }
)

import datetime as dt  # noqa: E402

import pyotp  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from scanner_common.config import get_settings  # noqa: E402
from scanner_common.models import SESSION_ACTIVE, Base, User, UserSession, utcnow  # noqa: E402


@pytest.fixture()
def app():
    from app import database
    from app.main import create_app

    get_settings.cache_clear()
    database.init_db(get_settings().database_url)
    Base.metadata.drop_all(database.engine())
    Base.metadata.create_all(database.engine())
    application = create_app(init_database=False)
    return application


@pytest.fixture()
def db(app):
    from app import database

    s = database.session_factory()()
    yield s
    s.close()


@pytest.fixture()
def client(app):
    with TestClient(app, base_url="http://testserver") as c:
        yield c


def make_user(db, username: str, role: str = "user", password: str = "correct horse battery staple", totp: bool = True):
    from app import totp as totp_mod
    from app.security import hash_password

    u = User(username=username, password_hash=hash_password(password), role=role)
    db.add(u)
    db.flush()
    secret = None
    if totp:
        secret = totp_mod.new_secret()
        totp_mod.set_pending_secret(u, secret)
        u.totp_enabled = True
    db.commit()
    u._test_secret = secret  # type: ignore[attr-defined]
    u._test_password = password  # type: ignore[attr-defined]
    return u


def login_as(client: TestClient, db, user: User) -> str:
    """Create an active session directly and install the cookie; returns the CSRF token."""
    from app.security import new_token, sha256_hex
    from app.sessions import cookie_name

    token = new_token()
    csrf = new_token(24)
    now = utcnow()
    db.add(UserSession(user_id=user.id, token_hash=sha256_hex(token), csrf_token=csrf, stage=SESSION_ACTIVE,
                       created_at=now, last_seen_at=now, expires_at=now + dt.timedelta(hours=1), ip="testclient"))
    db.commit()
    client.cookies.clear()
    client.cookies.set(cookie_name(), token)
    client.headers["X-CSRF-Token"] = csrf
    return csrf


def page_csrf(html: str) -> str:
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert m, "no csrf token in page"
    return m.group(1)


def totp_now(secret: str, offset_steps: int = 0) -> str:
    import time

    return pyotp.TOTP(secret).at(time.time() + offset_steps * 30)
