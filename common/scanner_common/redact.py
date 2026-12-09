"""Redaction of secrets in log messages and error strings."""
from __future__ import annotations

import logging
import re

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----", re.S), "[REDACTED PEM]"),
    (re.compile(r"<(key|tls-auth|tls-crypt|tls-crypt-v2|secret|pkcs12)>.*?</\1>", re.S | re.I), r"<\1>[REDACTED]</\1>"),
    (re.compile(r"(?i)(?<![a-z0-9])((?:[a-z0-9]+_)*(?:private ?key|preshared ?key|password2?|passwd|secret|token|authorization))(\s*[=:]\s*)([^\s&]+)"), r"\1\2[REDACTED]"),
    (re.compile(r"(?i)(://[^:/@\s]+:)([^@/\s]+)(@)"), r"\1[REDACTED]\3"),  # user:pass@host
    (re.compile(r"\bgAAAA[A-Za-z0-9_\-]{40,}={0,2}"), "[REDACTED FERNET]"),
    (re.compile(r"\b[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])"), "[REDACTED KEY]"),  # 32-byte base64 (WireGuard keys)
]


def redact(text: str) -> str:
    if not text:
        return text
    for pat, repl in _PATTERNS:
        text = pat.sub(repl, text)
    return text


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:
            return True
        red = redact(msg)
        if red != msg:
            record.msg = red
            record.args = ()
        if record.exc_text:
            record.exc_text = redact(record.exc_text)
        return True


def setup_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    handler.addFilter(RedactingFilter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level.upper())
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        lg = logging.getLogger(name)
        lg.handlers[:] = []
        lg.propagate = True
