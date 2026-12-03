"""Encryption at rest (Fernet) and masking helpers."""
from __future__ import annotations

import json
from functools import lru_cache
from typing import Any

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

from .config import get_settings


class CryptoError(Exception):
    pass


@lru_cache
def _fernet() -> MultiFernet:
    keys = [k.strip() for k in get_settings().app_encryption_key.split(",") if k.strip()]
    if not keys:
        raise CryptoError("APP_ENCRYPTION_KEY is not set")
    try:
        return MultiFernet([Fernet(k.encode()) for k in keys])
    except Exception as exc:  # never echo the key
        raise CryptoError("APP_ENCRYPTION_KEY is not a valid Fernet key") from exc


def reset_cache() -> None:
    _fernet.cache_clear()


def encrypt_bytes(data: bytes) -> bytes:
    return _fernet().encrypt(data)


def decrypt_bytes(token: bytes) -> bytes:
    try:
        return _fernet().decrypt(token)
    except InvalidToken as exc:
        raise CryptoError("could not decrypt stored secret (wrong APP_ENCRYPTION_KEY?)") from exc


def encrypt_str(value: str) -> bytes:
    return encrypt_bytes(value.encode())


def decrypt_str(token: bytes) -> str:
    return decrypt_bytes(token).decode()


def encrypt_json(obj: Any) -> bytes:
    return encrypt_bytes(json.dumps(obj, separators=(",", ":")).encode())


def decrypt_json(token: bytes) -> Any:
    return json.loads(decrypt_bytes(token))


def mask_secret(value: str | None, keep: int = 0) -> str:
    """Return a masked representation. `keep` trailing characters are kept (only use for non-secrets)."""
    if not value:
        return ""
    if keep <= 0 or len(value) <= keep * 2:
        return "•" * 8
    return "•" * 8 + value[-keep:]
