"""The built-in "Direct" exit: scans from the server's own internet connection."""
from __future__ import annotations

import json

from sqlalchemy.orm import Session

from scanner_common.config import get_settings
from scanner_common.crypto import encrypt_json
from scanner_common.models import EXIT_DIRECT, ROLE_ADMIN, VIS_SHARED, Exit, KeyValue, User

SEEDED_KEY = "direct_exit_seeded"
NAME = "Direct (this server)"
NOTES = "The server's own internet connection, no VPN or proxy. Scans come from your server's public IP."


def ensure_direct_exit(db: Session) -> Exit | None:
    """Create the shared Direct exit once (owned by the first admin). Deleting it keeps it deleted."""
    if not get_settings().direct_exit or db.get(KeyValue, SEEDED_KEY) is not None:
        return None
    admin = db.query(User).filter(User.role == ROLE_ADMIN).order_by(User.id).first()
    if admin is None:
        return None
    ex = Exit(owner_id=admin.id, name=NAME, notes=NOTES, type=EXIT_DIRECT, visibility=VIS_SHARED,
              config_enc=encrypt_json({}), preview_json=json.dumps({"route": "server's own connection (no tunnel)"}))
    db.add(ex)
    db.add(KeyValue(key=SEEDED_KEY, value="1"))
    db.flush()
    return ex


def restore_direct_exit(db: Session) -> Exit | None:
    """Re-create the Direct exit after it was deleted (by an admin, or by the 0004 migration bug)."""
    if not get_settings().direct_exit:
        return None
    existing = db.query(Exit).filter(Exit.type == EXIT_DIRECT).first()
    if existing is not None:
        return existing
    db.query(KeyValue).filter(KeyValue.key == SEEDED_KEY).delete()
    db.flush()
    return ensure_direct_exit(db)
