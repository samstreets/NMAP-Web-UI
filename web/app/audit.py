"""Audit log helper."""
from __future__ import annotations

import json
import logging
from typing import Any

from sqlalchemy.orm import Session

from scanner_common.models import AuditLog, User
from scanner_common.redact import redact

log = logging.getLogger("audit")


def audit(
    db: Session,
    action: str,
    *,
    actor: User | None = None,
    actor_name: str | None = None,
    ip: str = "",
    target_type: str = "",
    target_id: Any = "",
    detail: dict | str | None = None,
) -> None:
    if isinstance(detail, dict):
        detail_s = json.dumps(detail, sort_keys=True, default=str)
    else:
        detail_s = detail or ""
    detail_s = redact(detail_s)[:2000]
    name = actor.username if actor else (actor_name or "")
    db.add(
        AuditLog(
            actor_user_id=actor.id if actor else None,
            actor_name=name[:64],
            action=action,
            target_type=target_type,
            target_id=str(target_id)[:64],
            detail=detail_s,
            ip=ip[:64],
        )
    )
    db.flush()
    log.info("audit action=%s actor=%s target=%s:%s ip=%s", action, name, target_type, target_id, ip)
