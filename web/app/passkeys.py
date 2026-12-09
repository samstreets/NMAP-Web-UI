"""Passkeys (WebAuthn): relying-party settings, single-use challenges, registration and login checks.

A passkey login needs user verification (biometric or device PIN) on top of possession of the
key, so it counts as a complete two-factor login and skips both the password and TOTP steps.
"""
from __future__ import annotations

import datetime as dt
import json
from dataclasses import dataclass
from urllib.parse import urlparse

from fastapi import Request
from sqlalchemy.orm import Session
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, generate_user_handle
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    AuthenticatorTransport,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from scanner_common.config import get_settings
from scanner_common.models import Passkey, User, WebAuthnChallenge, utcnow

from .security import sha256_hex

CHALLENGE_TTL = dt.timedelta(minutes=5)
TIMEOUT_MS = 120_000
MAX_PASSKEYS_PER_USER = 20
PURPOSE_LOGIN = "login"
PURPOSE_REGISTER = "register"


class PasskeyError(Exception):
    """A ceremony failed; the message is safe to show to the user."""


@dataclass
class RelyingParty:
    rp_id: str
    origins: list[str]


def relying_party(request: Request) -> RelyingParty:
    s = get_settings()
    if s.webauthn_origin:
        origins = [o.strip().rstrip("/") for o in s.webauthn_origin.split(",") if o.strip()]
    else:
        host = request.headers.get("host", "") or request.url.netloc
        scheme = "https" if s.cookie_secure else request.url.scheme
        origins = [f"{scheme}://{host}"]
        for o in s.allowed_origin_list():
            if o not in origins:
                origins.append(o)
        # Behind a proxy that rewrites Host, the browser's Origin (already checked by csrf_protect
        # against Host and ALLOWED_ORIGINS) names the site the user actually opened.
        req_origin = (request.headers.get("origin") or "").rstrip("/")
        if req_origin in origins:
            origins.remove(req_origin)
            origins.insert(0, req_origin)
    rp_id = s.webauthn_rp_id or (urlparse(origins[0]).hostname or "")
    return RelyingParty(rp_id=rp_id, origins=origins)


# ---------------------------------------------------------------------------- challenges


def _binding(request: Request) -> str:
    """Challenges are tied to the browser's pre-auth cookie, so a challenge cannot be used elsewhere."""
    return sha256_hex("webauthn:" + (getattr(request.state, "pre_csrf", "") or ""))


def _store_challenge(db: Session, request: Request, purpose: str, challenge: bytes, user_id: int | None = None) -> None:
    now = utcnow()
    db.query(WebAuthnChallenge).filter(WebAuthnChallenge.expires_at < now).delete()
    db.add(WebAuthnChallenge(purpose=purpose, challenge=challenge, binding=_binding(request), user_id=user_id, expires_at=now + CHALLENGE_TTL))
    db.flush()


def _take_challenge(db: Session, request: Request, purpose: str, credential: dict) -> WebAuthnChallenge:
    """Find and consume (delete) the challenge the browser answered. Single use, success or not."""
    try:
        cdj = base64url_to_bytes(credential["response"]["clientDataJSON"])
        challenge = base64url_to_bytes(json.loads(cdj)["challenge"])
    except (KeyError, TypeError, ValueError):
        raise PasskeyError("Malformed passkey response.") from None
    row = db.query(WebAuthnChallenge).filter(WebAuthnChallenge.challenge == challenge).one_or_none()
    if row is None:
        raise PasskeyError("This passkey request has expired. Try again.")
    db.delete(row)
    db.flush()
    if row.purpose != purpose or row.binding != _binding(request) or row.expires_at < utcnow():
        raise PasskeyError("This passkey request has expired. Try again.")
    return row


def _transports(p: Passkey) -> list[AuthenticatorTransport]:
    out = []
    for t in (p.transports or "").split(","):
        try:
            out.append(AuthenticatorTransport(t))
        except ValueError:
            pass
    return out


# ---------------------------------------------------------------------------- registration


def registration_options(db: Session, request: Request, user: User) -> str:
    rp = relying_party(request)
    if user.webauthn_user_id is None:
        user.webauthn_user_id = generate_user_handle()
    opts = generate_registration_options(
        rp_id=rp.rp_id,
        rp_name=get_settings().webauthn_rp_name,
        user_id=user.webauthn_user_id,
        user_name=user.username,
        timeout=TIMEOUT_MS,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=[PublicKeyCredentialDescriptor(id=p.credential_id, transports=_transports(p)) for p in user.passkeys],
    )
    _store_challenge(db, request, PURPOSE_REGISTER, opts.challenge, user.id)
    return options_to_json(opts)


def register(db: Session, request: Request, user: User, credential: dict, name: str) -> Passkey:
    row = _take_challenge(db, request, PURPOSE_REGISTER, credential)
    if row.user_id != user.id:
        raise PasskeyError("This passkey request has expired. Try again.")
    if len(user.passkeys) >= MAX_PASSKEYS_PER_USER:
        raise PasskeyError(f"You can register at most {MAX_PASSKEYS_PER_USER} passkeys.")
    rp = relying_party(request)
    try:
        v = verify_registration_response(
            credential=credential,
            expected_challenge=row.challenge,
            expected_rp_id=rp.rp_id,
            expected_origin=rp.origins,
            require_user_verification=True,
        )
    except (WebAuthnException, KeyError, TypeError, ValueError):
        raise PasskeyError("The passkey could not be verified.") from None
    if db.query(Passkey.id).filter(Passkey.credential_id == v.credential_id).first():
        raise PasskeyError("That passkey is already registered.")
    transports = credential.get("response", {}).get("transports") or []
    transports = ",".join(t for t in transports if isinstance(t, str) and t in {x.value for x in AuthenticatorTransport})
    pk = Passkey(
        user_id=user.id,
        credential_id=v.credential_id,
        public_key=v.credential_public_key,
        sign_count=v.sign_count,
        transports=transports[:128],
        backed_up=bool(v.credential_backed_up),
        name=(name or "").strip()[:64] or "Passkey",
    )
    db.add(pk)
    db.flush()
    return pk


# ---------------------------------------------------------------------------- login


def login_options(db: Session, request: Request) -> str:
    """Options for a username-less login: the browser offers every passkey it has for this site."""
    rp = relying_party(request)
    opts = generate_authentication_options(rp_id=rp.rp_id, timeout=TIMEOUT_MS, user_verification=UserVerificationRequirement.REQUIRED)
    _store_challenge(db, request, PURPOSE_LOGIN, opts.challenge)
    return options_to_json(opts)


def authenticate(db: Session, request: Request, credential: dict) -> tuple[User, Passkey]:
    """Verify a login assertion. Returns (user, passkey); raises PasskeyError if it is not valid.

    The user may be inactive: the caller decides (and audits) that."""
    row = _take_challenge(db, request, PURPOSE_LOGIN, credential)
    try:
        cred_id = base64url_to_bytes(credential["rawId"])
    except (KeyError, TypeError, ValueError):
        raise PasskeyError("Malformed passkey response.") from None
    pk = db.query(Passkey).filter(Passkey.credential_id == cred_id).one_or_none()
    if pk is None:
        raise PasskeyError("This passkey is not registered here. It may have been removed.")
    user = pk.user
    # For discoverable credentials the authenticator reports the user handle; it must match the owner.
    handle = (credential.get("response") or {}).get("userHandle")
    if handle:
        try:
            if base64url_to_bytes(handle) != user.webauthn_user_id:
                raise PasskeyError("The passkey could not be verified.")
        except (TypeError, ValueError):
            raise PasskeyError("Malformed passkey response.") from None
    rp = relying_party(request)
    try:
        v = verify_authentication_response(
            credential=credential,
            expected_challenge=row.challenge,
            expected_rp_id=rp.rp_id,
            expected_origin=rp.origins,
            credential_public_key=pk.public_key,
            credential_current_sign_count=pk.sign_count,
            require_user_verification=True,
        )
    except (WebAuthnException, KeyError, TypeError, ValueError):
        raise PasskeyError("The passkey could not be verified.") from None
    pk.sign_count = v.new_sign_count
    pk.backed_up = bool(v.credential_backed_up)
    pk.last_used_at = utcnow()
    return user, pk
