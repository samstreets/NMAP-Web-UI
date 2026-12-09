"""Passkeys (WebAuthn): registration from the account page and one-step login, against a software authenticator."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import struct

import cbor2
from conftest import login_as, make_user, page_csrf
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from scanner_common.models import AuditLog, Passkey, SESSION_ACTIVE, UserSession

ORIGIN = "http://testserver"
PASSWORD = "correct horse battery staple"

FLAG_UP, FLAG_UV, FLAG_AT = 0x01, 0x04, 0x40


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class SoftAuthenticator:
    """A minimal platform authenticator: one ES256 discoverable credential, 'none' attestation."""

    def __init__(self, user_verification: bool = True):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cred_id = os.urandom(32)
        self.user_handle: bytes | None = None
        self.rp_id = ""
        self.sign_count = 0
        self.uv = user_verification

    def _flags(self, extra: int = 0) -> bytes:
        return bytes([FLAG_UP | (FLAG_UV if self.uv else 0) | extra])

    def _client_data(self, typ: str, challenge: str, origin: str) -> bytes:
        return json.dumps({"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": False}).encode()

    def create(self, options: dict, origin: str = ORIGIN) -> dict:
        self.rp_id = options["rp"]["id"]
        self.user_handle = unb64u(options["user"]["id"])
        nums = self.key.public_key().public_numbers()
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: nums.x.to_bytes(32, "big"), -3: nums.y.to_bytes(32, "big")})
        auth_data = (
            hashlib.sha256(self.rp_id.encode()).digest() + self._flags(FLAG_AT) + struct.pack(">I", self.sign_count)
            + b"\0" * 16 + struct.pack(">H", len(self.cred_id)) + self.cred_id + cose
        )
        att = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        cdj = self._client_data("webauthn.create", options["challenge"], origin)
        return {"id": b64u(self.cred_id), "rawId": b64u(self.cred_id), "type": "public-key", "clientExtensionResults": {},
                "response": {"clientDataJSON": b64u(cdj), "attestationObject": b64u(att), "transports": ["internal", "hybrid"]}}

    def get(self, options: dict, origin: str = ORIGIN) -> dict:
        assert options["rpId"] == self.rp_id
        self.sign_count += 1
        auth_data = hashlib.sha256(self.rp_id.encode()).digest() + self._flags() + struct.pack(">I", self.sign_count)
        cdj = self._client_data("webauthn.get", options["challenge"], origin)
        sig = self.key.sign(auth_data + hashlib.sha256(cdj).digest(), ec.ECDSA(hashes.SHA256()))
        return {"id": b64u(self.cred_id), "rawId": b64u(self.cred_id), "type": "public-key", "clientExtensionResults": {},
                "response": {"clientDataJSON": b64u(cdj), "authenticatorData": b64u(auth_data), "signature": b64u(sig),
                             "userHandle": b64u(self.user_handle or b"")}}


def add_passkey(client, auth: SoftAuthenticator, name: str = "Laptop"):
    r = client.post("/account/passkeys/options", json={"current_password": PASSWORD})
    assert r.status_code == 200, r.text
    opts = r.json()
    assert opts["authenticatorSelection"]["residentKey"] == "required"
    assert opts["authenticatorSelection"]["userVerification"] == "required"
    return client.post("/account/passkeys", json={"credential": auth.create(opts), "name": name})


def login_csrf(client) -> str:
    client.cookies.clear()
    client.headers.pop("X-CSRF-Token", None)
    return page_csrf(client.get("/login").text)


def passkey_login(client, auth: SoftAuthenticator, origin: str = ORIGIN):
    csrf = login_csrf(client)
    r = client.post("/login/passkey/options", headers={"X-CSRF-Token": csrf})
    assert r.status_code == 200, r.text
    opts = r.json()
    assert opts["userVerification"] == "required" and not opts.get("allowCredentials")
    return client.post("/login/passkey", json={"credential": auth.get(opts, origin)}, headers={"X-CSRF-Token": csrf})


def test_register_then_log_in_with_passkey_only(client, db):
    u = make_user(db, "pam")
    login_as(client, db, u)
    auth = SoftAuthenticator()
    r = add_passkey(client, auth, "MacBook")
    assert r.status_code == 200 and r.json()["redirect"].startswith("/account")
    page = client.get("/account").text
    assert "MacBook" in page

    r = passkey_login(client, auth)
    assert r.status_code == 200, r.text
    assert r.json()["redirect"] == "/scans"
    # a full session straight away: no password, no TOTP
    assert client.get("/account", headers={"X-CSRF-Token": ""}).status_code == 200
    db.expire_all()
    sess = db.query(UserSession).filter_by(user_id=u.id, revoked_at=None).order_by(UserSession.id.desc()).first()
    assert sess.stage == SESSION_ACTIVE
    pk = db.query(Passkey).one()
    assert pk.sign_count == 1 and pk.last_used_at is not None
    assert db.query(AuditLog).filter_by(action="login.success", actor_name="pam").count() == 1


def test_adding_passkey_requires_current_password(client, db):
    u = make_user(db, "quinn")
    login_as(client, db, u)
    r = client.post("/account/passkeys/options", json={"current_password": "not my password"})
    assert r.status_code == 400 and "incorrect" in r.json()["error"]
    assert db.query(Passkey).count() == 0


def test_login_challenge_is_single_use(client, db):
    u = make_user(db, "rita")
    login_as(client, db, u)
    auth = SoftAuthenticator()
    add_passkey(client, auth)
    csrf = login_csrf(client)
    opts = client.post("/login/passkey/options", headers={"X-CSRF-Token": csrf}).json()
    assertion = auth.get(opts)
    assert client.post("/login/passkey", json={"credential": assertion}, headers={"X-CSRF-Token": csrf}).status_code == 200
    client.cookies.delete("mes_session")
    r = client.post("/login/passkey", json={"credential": assertion}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 401
    assert "mes_session" not in client.cookies


def test_challenge_bound_to_browser(client, db, app):
    from fastapi.testclient import TestClient

    u = make_user(db, "sven")
    login_as(client, db, u)
    auth = SoftAuthenticator()
    add_passkey(client, auth)
    csrf = login_csrf(client)
    opts = client.post("/login/passkey/options", headers={"X-CSRF-Token": csrf}).json()
    assertion = auth.get(opts)
    with TestClient(app, base_url="http://testserver") as other:
        other_csrf = page_csrf(other.get("/login").text)
        r = other.post("/login/passkey", json={"credential": assertion}, headers={"X-CSRF-Token": other_csrf})
        assert r.status_code == 401


def test_wrong_origin_rejected(client, db):
    u = make_user(db, "tara")
    login_as(client, db, u)
    auth = SoftAuthenticator()
    add_passkey(client, auth)
    r = passkey_login(client, auth, origin="https://evil.example")
    assert r.status_code == 401


def test_user_verification_required(client, db):
    u = make_user(db, "uma")
    login_as(client, db, u)
    r = add_passkey(client, SoftAuthenticator(user_verification=False))
    assert r.status_code == 400
    assert db.query(Passkey).count() == 0


def test_disabled_user_cannot_use_passkey(client, db):
    u = make_user(db, "vera")
    login_as(client, db, u)
    auth = SoftAuthenticator()
    add_passkey(client, auth)
    db.expire_all()
    u.is_active = False
    db.commit()
    r = passkey_login(client, auth)
    assert r.status_code == 401 and "disabled" in r.json()["error"]


def test_removed_passkey_no_longer_works_and_is_owner_only(client, db):
    u = make_user(db, "wade")
    other = make_user(db, "xena")
    login_as(client, db, u)
    auth = SoftAuthenticator()
    add_passkey(client, auth)
    pk = db.query(Passkey).one()
    login_as(client, db, other)
    assert client.post(f"/account/passkeys/{pk.id}/delete", follow_redirects=False).status_code == 404
    login_as(client, db, u)
    assert client.post(f"/account/passkeys/{pk.id}/delete", follow_redirects=False).status_code == 303
    db.expire_all()
    assert db.query(Passkey).count() == 0
    assert passkey_login(client, auth).status_code == 401


def test_same_authenticator_cannot_register_twice(client, db):
    u = make_user(db, "yara")
    login_as(client, db, u)
    auth = SoftAuthenticator()
    assert add_passkey(client, auth).status_code == 200
    opts = client.post("/account/passkeys/options", json={"current_password": PASSWORD}).json()
    assert [c["id"] for c in opts["excludeCredentials"]] == [b64u(auth.cred_id)]
    r = client.post("/account/passkeys", json={"credential": auth.create(opts), "name": "again"})
    assert r.status_code == 400 and "already registered" in r.json()["error"]


def test_admin_2fa_reset_removes_passkeys(client, db):
    admin = make_user(db, "zed", role="admin")
    u = make_user(db, "zoe")
    login_as(client, db, u)
    auth = SoftAuthenticator()
    add_passkey(client, auth)
    login_as(client, db, admin)
    r = client.post(f"/admin/users/{u.id}/reset-2fa", follow_redirects=False)
    assert r.status_code == 303
    db.expire_all()
    assert db.query(Passkey).count() == 0
    assert passkey_login(client, auth).status_code == 401


# --------------------------------------------------------------------------- deployment robustness


def test_add_form_never_puts_password_in_url(client, db):
    """Without JavaScript the form must POST (never GET), so the password cannot end up in a URL or access log."""
    import re

    u = make_user(db, "abel")
    login_as(client, db, u)
    page = client.get("/account").text
    form = re.search(r'<form id="passkey-add"[^>]*>', page).group(0)
    assert 'method="post"' in form and 'action="/account/passkeys/nojs"' in form
    r = client.post("/account/passkeys/nojs", data={"current_password": PASSWORD, "name": "x"}, follow_redirects=False)
    assert r.status_code == 303 and "notice=passkey_nojs" in r.headers["location"]
    assert PASSWORD.replace(" ", "+") not in r.headers["location"]


def test_static_urls_are_versioned(client):
    page = client.get("/login").text
    assert re.search(r'src="/static/app\.js\?v=[0-9a-f]{12}"', page)
    assert re.search(r'href="/static/app\.css\?v=[0-9a-f]{12}"', page)


def test_access_log_redacts_password_query_params():
    from scanner_common.redact import redact

    line = '172.19.0.1:41618 - "GET /account?name=Proton&current_password=B%23QdtGnPTX HTTP/1.1" 200'
    out = redact(line)
    assert "B%23Qdt" not in out and "name=Proton" in out


def test_rp_follows_allowed_origin_when_proxy_rewrites_host(client, db, monkeypatch):
    """A tunnel/proxy that rewrites Host (e.g. to web:8000): the browser's Origin, if allowed, sets the RP ID."""
    from scanner_common.config import get_settings

    monkeypatch.setenv("ALLOWED_ORIGINS", "http://scan.example.com")
    get_settings.cache_clear()
    try:
        u = make_user(db, "bert")
        login_as(client, db, u)
        hdrs = {"Origin": "http://scan.example.com"}
        opts = client.post("/account/passkeys/options", json={"current_password": PASSWORD}, headers=hdrs).json()
        assert opts["rp"]["id"] == "scan.example.com"
        auth = SoftAuthenticator()
        r = client.post("/account/passkeys", json={"credential": auth.create(opts, origin="http://scan.example.com"), "name": "t"}, headers=hdrs)
        assert r.status_code == 200, r.text
        csrf = login_csrf(client)
        h = {"X-CSRF-Token": csrf, **hdrs}
        opts = client.post("/login/passkey/options", headers=h).json()
        assert opts["rpId"] == "scan.example.com"
        r = client.post("/login/passkey", json={"credential": auth.get(opts, origin="http://scan.example.com")}, headers=h)
        assert r.status_code == 200, r.text
    finally:
        monkeypatch.delenv("ALLOWED_ORIGINS")
        get_settings.cache_clear()
