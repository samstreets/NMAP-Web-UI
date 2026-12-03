"""Password hashing/policy, token helpers and client IP detection."""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import secrets
from functools import lru_cache
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Request

from scanner_common.config import get_settings

COMMON_PASSWORDS_FILE = Path(__file__).parent / "data" / "common-passwords.txt"


@lru_cache
def _hasher() -> PasswordHasher:
    s = get_settings()
    return PasswordHasher(time_cost=s.argon2_time_cost, memory_cost=s.argon2_memory_cost, parallelism=s.argon2_parallelism)


def hash_password(password: str) -> str:
    return _hasher().hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher().verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


_DUMMY_HASH: str | None = None


def dummy_verify() -> None:
    """Spend roughly the same time as a real verification (unknown user / disabled account)."""
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password(secrets.token_urlsafe(16))
    verify_password(_DUMMY_HASH, "not-the-password")


def needs_rehash(password_hash: str) -> bool:
    try:
        return _hasher().check_needs_rehash(password_hash)
    except InvalidHashError:
        return True


@lru_cache
def _common_passwords() -> frozenset[str]:
    try:
        lines = COMMON_PASSWORDS_FILE.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:  # pragma: no cover
        return frozenset()
    return frozenset(line.strip().lower() for line in lines if line.strip() and not line.startswith("#"))


def password_problems(password: str, username: str = "") -> list[str]:
    """Return a list of problems (empty if acceptable). Length + blocklist only, no composition rules."""
    s = get_settings()
    problems = []
    if len(password) < s.password_min_length:
        problems.append(f"Password must be at least {s.password_min_length} characters.")
    if len(password) > 1024:
        problems.append("Password is too long (max 1024 characters).")
    low = password.lower()
    if low in _common_passwords():
        problems.append("This password is too common; choose another.")
    if username and low == username.lower():
        problems.append("Password must not be the username.")
    if len(set(password)) < 4 and len(password) >= 1:
        problems.append("Password is too repetitive.")
    return problems


def new_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def hmac_hex(value: str, purpose: str) -> str:
    key = hashlib.sha256((purpose + ":" + get_settings().session_secret).encode()).digest()
    return hmac.new(key, value.encode(), hashlib.sha256).hexdigest()


def client_ip(request: Request) -> str:
    peer = request.client.host if request.client else ""
    s = get_settings()
    nets = s.trusted_proxy_networks()
    if not nets or not peer:
        return peer
    try:
        if not any(ipaddress.ip_address(peer) in n for n in nets):
            return peer
    except ValueError:
        return peer
    xff = request.headers.get("x-forwarded-for", "")
    hops = [h.strip() for h in xff.split(",") if h.strip()]
    # walk from the right, skipping trusted proxies; first untrusted hop is the client
    for hop in reversed(hops):
        try:
            ip = ipaddress.ip_address(hop)
        except ValueError:
            return peer
        if not any(ip in n for n in nets):
            return str(ip)
    return hops[0] if hops else peer
