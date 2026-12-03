"""Authentication: setup, password policy, TOTP enrolment/login, replay, recovery codes, lockout, sessions, CSRF."""
from __future__ import annotations

import datetime as dt

import pyotp
from conftest import login_as, make_user, page_csrf, totp_now

from scanner_common.models import AuditLog, KeyValue, RecoveryCode, User, UserSession, utcnow


def http_login_password(client, username, password):
    r = client.get("/login")
    return client.post("/login", data={"username": username, "password": password, "csrf_token": page_csrf(r.text)}, follow_redirects=False)


def http_submit_code(client, code, path="/login/2fa"):
    r = client.get(path)
    return client.post(path, data={"code": code, "csrf_token": page_csrf(r.text)}, follow_redirects=False)


# --------------------------------------------------------------------------- setup


def test_setup_requires_one_time_token(client, db):
    from app.main import ensure_setup_token

    token = ensure_setup_token()
    assert token
    r = client.get("/setup")
    assert r.status_code == 200
    csrf = page_csrf(r.text)
    data = {"setup_token": "wrong", "username": "admin", "password": "a sufficiently long pw", "password2": "a sufficiently long pw", "csrf_token": csrf}
    r = client.post("/setup", data=data)
    assert r.status_code == 403
    assert db.query(User).count() == 0
    data["setup_token"] = token
    r = client.post("/setup", data=data, follow_redirects=False)
    assert r.status_code == 303
    db.expire_all()
    admin = db.query(User).one()
    assert admin.role == "admin" and not admin.totp_enabled
    assert db.get(KeyValue, "setup_token_sha256") is None
    # setup is closed now
    r = client.get("/setup", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_password_policy():
    from app.security import password_problems

    assert password_problems("short")
    assert password_problems("passwordpassword")  # in the common list
    assert password_problems("aaaaaaaaaaaaaaaa")  # too repetitive
    assert password_problems("alice-the-user", "alice-the-user")
    assert password_problems("Tr0ub4dor&3 is long") == []
    assert password_problems("correct horse battery staple") == []


def test_passwords_hashed_with_argon2id(db):
    u = make_user(db, "alice")
    assert u.password_hash.startswith("$argon2id$")


# --------------------------------------------------------------------------- enrolment + login


def test_first_login_forces_totp_enrolment(client, db):
    make_user(db, "bob", totp=False)
    r = http_login_password(client, "bob", "correct horse battery staple")
    assert r.status_code == 303 and r.headers["location"] == "/login/enroll"
    # a pending session cannot reach the app
    assert client.get("/account", follow_redirects=False).headers["location"] == "/login"

    r = client.get("/login/enroll")
    assert r.status_code == 200 and "<svg" in r.text
    db.expire_all()
    u = db.query(User).filter_by(username="bob").one()
    from app import totp

    secret = totp.get_secret(u)
    assert secret and secret in r.text
    assert secret.encode() not in u.totp_secret_enc  # encrypted at rest

    # wrong code first
    r = http_submit_code(client, "000000", "/login/enroll")
    assert r.status_code == 400
    r = http_submit_code(client, pyotp.TOTP(secret).now(), "/login/enroll")
    assert r.status_code == 200 and "recovery codes" in r.text.lower()
    codes = [c for c in __import__("re").findall(r"<code>([a-z0-9-]{14})</code>", r.text)]
    assert len(codes) == 10
    db.expire_all()
    u = db.query(User).filter_by(username="bob").one()
    assert u.totp_enabled
    stored = db.query(RecoveryCode).filter_by(user_id=u.id).all()
    assert len(stored) == 10 and all(c not in {s.code_hash for s in stored} for c in codes)
    assert client.get("/account").status_code == 200


def test_full_login_with_totp(client, db):
    u = make_user(db, "carol")
    r = http_login_password(client, "carol", "correct horse battery staple")
    assert r.headers["location"] == "/login/2fa"
    pending_cookie = client.cookies.get("mes_session")
    r = http_submit_code(client, totp_now(u._test_secret))
    assert r.status_code == 303 and r.headers["location"] == "/scans"
    # session token rotated on promotion (no fixation)
    assert client.cookies.get("mes_session") != pending_cookie
    assert client.get("/account").status_code == 200
    db.expire_all()
    assert db.query(AuditLog).filter_by(action="login.success", actor_name="carol").count() == 1


def test_wrong_password_generic_error(client, db):
    make_user(db, "dave")
    r = http_login_password(client, "dave", "wrong password here")
    assert r.status_code == 401 and "Invalid username or password" in r.text
    r = http_login_password(client, "nobody", "wrong password here")
    assert r.status_code == 401 and "Invalid username or password" in r.text
    assert db.query(AuditLog).filter_by(action="login.failure").count() == 2


def test_disabled_user_cannot_log_in(client, db):
    u = make_user(db, "erin")
    u.is_active = False
    db.commit()
    r = http_login_password(client, "erin", "correct horse battery staple")
    assert r.status_code == 401


# --------------------------------------------------------------------------- replay + recovery


def test_totp_code_cannot_be_replayed(db):
    from app import totp

    u = make_user(db, "frank")
    code = totp_now(u._test_secret)
    assert totp.verify_totp(db, u, code) is True
    db.commit()
    assert totp.verify_totp(db, u, code) is False  # same step again
    # an older (previous-step) code is also rejected once a newer step was used
    older = totp_now(u._test_secret, -1)
    assert totp.verify_totp(db, u, older) is False


def test_totp_replay_rejected_over_http(client, db):
    u = make_user(db, "gina")
    code = totp_now(u._test_secret)
    http_login_password(client, "gina", "correct horse battery staple")
    assert http_submit_code(client, code).status_code == 303
    client.cookies.clear()
    http_login_password(client, "gina", "correct horse battery staple")
    r = http_submit_code(client, code)
    assert r.status_code == 401 and "Invalid code" in r.text


def test_totp_window_and_format(db):
    from app import totp

    u = make_user(db, "hank")
    import time

    now = time.time()
    assert totp.matching_step(u._test_secret, pyotp.TOTP(u._test_secret).at(now - 30), now) is not None
    assert totp.matching_step(u._test_secret, pyotp.TOTP(u._test_secret).at(now - 120), now) is None
    assert totp.matching_step(u._test_secret, "12345", now) is None
    assert totp.matching_step(u._test_secret, "abcdef", now) is None


def test_recovery_codes_single_use(client, db):
    from app import totp

    u = make_user(db, "ivy")
    codes = totp.generate_recovery_codes(db, u)
    db.commit()
    http_login_password(client, "ivy", "correct horse battery staple")
    assert http_submit_code(client, codes[0]).status_code == 303
    assert client.get("/account").status_code == 200
    client.cookies.clear()
    http_login_password(client, "ivy", "correct horse battery staple")
    assert http_submit_code(client, codes[0]).status_code == 401  # already used
    assert http_submit_code(client, codes[1].upper()).status_code == 303  # case-insensitive, still valid
    db.expire_all()
    assert totp.remaining_recovery_codes(db, u) == 8


def test_regenerate_recovery_codes_invalidates_old(client, db):
    from app import totp

    u = make_user(db, "jack")
    old = totp.generate_recovery_codes(db, u)
    db.commit()
    csrf = login_as(client, db, u)
    r = client.post("/account/recovery-codes", data={"current_password": "wrong", "csrf_token": csrf})
    assert r.status_code == 400
    r = client.post("/account/recovery-codes", data={"current_password": u._test_password, "csrf_token": csrf})
    assert r.status_code == 200
    db.expire_all()
    assert totp.use_recovery_code(db, u, old[0]) is False


# --------------------------------------------------------------------------- throttling


def test_password_lockout_with_backoff(client, db):
    from app import ratelimit

    make_user(db, "kate")
    for _ in range(5):
        assert http_login_password(client, "kate", "wrong password!!").status_code == 401
    r = http_login_password(client, "kate", "correct horse battery staple")
    assert r.status_code == 429  # correct password but locked out for now
    db.expire_all()
    assert ratelimit.is_locked(db, "kate")
    # backoff grows exponentially: count=5 -> 2s, count=6 -> 4s, ...
    assert ratelimit._wait(5, 5, utcnow()) in (1, 2)
    assert ratelimit._wait(8, 5, utcnow()) in (15, 16)
    assert ratelimit._wait(50, 5, utcnow()) <= 900


def test_totp_failures_lock_and_end_pending_session(client, db):
    u = make_user(db, "liam")
    http_login_password(client, "liam", "correct horse battery staple")
    statuses = [http_submit_code(client, "000000").status_code for _ in range(5)]
    assert statuses[:4] == [401, 401, 401, 401]
    # after 5 failures the pending session is revoked and the account throttled
    r = client.get("/login/2fa", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    r = http_login_password(client, "liam", "correct horse battery staple")
    assert r.status_code == 429
    assert u.id


def test_per_ip_throttling(client, db):
    from app import ratelimit

    for i in range(20):
        ratelimit.record_attempt(db, "password", f"user{i}", "203.0.113.5", False)
    db.commit()
    assert ratelimit.seconds_until_allowed(db, "someone-else", "203.0.113.5") > 0
    assert ratelimit.seconds_until_allowed(db, "someone-else", "203.0.113.6") == 0


# --------------------------------------------------------------------------- sessions


def test_idle_and_absolute_timeouts(client, db):
    u = make_user(db, "mia")
    login_as(client, db, u)
    assert client.get("/account").status_code == 200
    s = db.query(UserSession).filter_by(user_id=u.id).one()
    s.last_seen_at = utcnow() - dt.timedelta(minutes=31)
    db.commit()
    assert client.get("/account", follow_redirects=False).status_code == 303
    login_as(client, db, u)
    s = db.query(UserSession).filter_by(user_id=u.id, revoked_at=None).order_by(UserSession.id.desc()).first()
    s.expires_at = utcnow() - dt.timedelta(seconds=1)
    db.commit()
    assert client.get("/account", follow_redirects=False).status_code == 303


def test_logout_everywhere(client, db, app):
    from fastapi.testclient import TestClient

    u = make_user(db, "noah")
    other = TestClient(app)
    login_as(other, db, u)
    csrf = login_as(client, db, u)
    assert other.get("/account").status_code == 200
    r = client.post("/account/sessions/logout-all", data={"csrf_token": csrf}, follow_redirects=False)
    assert r.status_code == 303
    assert other.get("/account", follow_redirects=False).status_code == 303
    assert client.get("/account").status_code == 200


def test_password_change_revokes_other_sessions(client, db, app):
    from fastapi.testclient import TestClient

    u = make_user(db, "olga")
    other = TestClient(app)
    login_as(other, db, u)
    csrf = login_as(client, db, u)
    r = client.post("/account/password", data={"current_password": u._test_password, "new_password": "a brand new passphrase",
                                               "new_password2": "a brand new passphrase", "csrf_token": csrf}, follow_redirects=False)
    assert r.status_code == 303
    assert other.get("/account", follow_redirects=False).status_code == 303


def test_must_change_password_is_enforced(client, db):
    u = make_user(db, "pete")
    u.must_change_password = True
    db.commit()
    login_as(client, db, u)
    r = client.get("/account", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/account/password")
    assert client.get("/account/password").status_code == 200


def test_session_cookie_flags(client, db):
    make_user(db, "quinn")
    r = http_login_password(client, "quinn", "correct horse battery staple")
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie and "path=/" in cookie


# --------------------------------------------------------------------------- CSRF + headers


def test_post_without_csrf_rejected(client, db):
    u = make_user(db, "rita")
    login_as(client, db, u)
    del client.headers["X-CSRF-Token"]
    r = client.post("/account/sessions/logout-all", data={})
    assert r.status_code == 403
    r = client.post("/account/sessions/logout-all", data={"csrf_token": "forged"})
    assert r.status_code == 403
    r = client.post("/login", data={"username": "rita", "password": "x"})
    assert r.status_code == 403


def test_cross_origin_post_rejected(client, db):
    u = make_user(db, "sam")
    login_as(client, db, u)
    r = client.post("/account/sessions/logout-all", data={}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403
    r = client.post("/account/sessions/logout-all", data={}, headers={"Origin": "null"})
    assert r.status_code == 403
    r = client.post("/account/sessions/logout-all", data={}, headers={"Origin": "http://testserver"}, follow_redirects=False)
    assert r.status_code == 303  # same origin (with a valid token) is fine


def test_every_state_changing_route_requires_csrf(app, client, db):
    """Enumerate all non-GET routes and make sure each rejects a request without a CSRF token."""
    u = make_user(db, "tina", role="admin")
    login_as(client, db, u)
    del client.headers["X-CSRF-Token"]
    def all_routes(routes):
        for r in routes:
            sub = getattr(r, "original_router", None)
            if sub is not None:
                yield from all_routes(sub.routes)
            else:
                yield r

    checked = 0
    for route in all_routes(app.routes):
        methods = getattr(route, "methods", None) or set()
        for m in methods - {"GET", "HEAD", "OPTIONS"}:
            path = route.path.replace("{user_id}", "1").replace("{exit_id}", "1").replace("{scan_id}", "1").replace("{session_id}", "1")
            r = client.request(m, path, data={"x": "y"})
            assert r.status_code == 403, f"{m} {route.path} returned {r.status_code} without CSRF token"
            checked += 1
    assert checked >= 15


def test_security_headers(client):
    r = client.get("/login", follow_redirects=False)
    h = r.headers
    assert "default-src 'none'" in h["content-security-policy"]
    assert "frame-ancestors 'none'" in h["content-security-policy"]
    assert h["x-frame-options"] == "DENY"
    assert h["x-content-type-options"] == "nosniff"
    assert h["referrer-policy"] == "same-origin"


def test_admin_can_reset_2fa(client, db):
    admin = make_user(db, "uma", role="admin")
    victim = make_user(db, "vic")
    csrf = login_as(client, db, admin)
    r = client.post(f"/admin/users/{victim.id}/reset-2fa", data={"csrf_token": csrf}, follow_redirects=False)
    assert r.status_code == 303
    db.expire_all()
    v = db.get(User, victim.id)
    assert not v.totp_enabled and v.totp_secret_enc is None
    assert db.query(AuditLog).filter_by(action="2fa.reset_by_admin").count() == 1


def test_admin_cannot_remove_last_admin(client, db):
    admin = make_user(db, "wes", role="admin")
    csrf = login_as(client, db, admin)
    r = client.post(f"/admin/users/{admin.id}/delete", data={"csrf_token": csrf})
    assert r.status_code == 400
    r = client.post(f"/admin/users/{admin.id}/active", data={"active": "0", "csrf_token": csrf})
    assert r.status_code == 400


def test_admin_create_user_forces_password_change(client, db):
    admin = make_user(db, "xena", role="admin")
    csrf = login_as(client, db, admin)
    r = client.post("/admin/users", data={"username": "newbie", "password": "temporary but long", "role": "user", "csrf_token": csrf}, follow_redirects=False)
    assert r.status_code == 303
    db.expire_all()
    nu = db.query(User).filter_by(username="newbie").one()
    assert nu.must_change_password and not nu.totp_enabled
    r = client.post("/admin/users", data={"username": "weak", "password": "short", "role": "user", "csrf_token": csrf})
    assert r.status_code == 400
