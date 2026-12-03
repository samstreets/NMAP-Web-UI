"""Authorization rules. Every router goes through these helpers; none filters ad hoc.

* Users see and use their own exits plus exits shared by admins.
* Exits can be edited/deleted by their owner; shared exits by any admin.
* Users see their own scans; admins see all scans.
* Anything a user may not see is reported as 404 (no existence oracle).
"""
from __future__ import annotations

from fastapi import HTTPException
from sqlalchemy import or_
from sqlalchemy.orm import Query, Session

from scanner_common.models import VIS_SHARED, Exit, Scan, User


def visible_exits(db: Session, user: User) -> Query:
    return db.query(Exit).filter(or_(Exit.owner_id == user.id, Exit.visibility == VIS_SHARED))


def can_use_exit(user: User, ex: Exit) -> bool:
    return ex.owner_id == user.id or ex.visibility == VIS_SHARED


def can_edit_exit(user: User, ex: Exit) -> bool:
    if ex.owner_id == user.id:
        return True
    return ex.visibility == VIS_SHARED and user.is_admin


def get_exit_for_use(db: Session, user: User, exit_id: int) -> Exit:
    ex = db.get(Exit, exit_id)
    if ex is None or not can_use_exit(user, ex):
        raise HTTPException(status_code=404, detail="Exit not found.")
    return ex


def get_exit_for_edit(db: Session, user: User, exit_id: int) -> Exit:
    ex = get_exit_for_use(db, user, exit_id)
    if not can_edit_exit(user, ex):
        raise HTTPException(status_code=403, detail="Only the owner or an admin can modify this exit.")
    return ex


def visible_scans(db: Session, user: User) -> Query:
    q = db.query(Scan)
    if not user.is_admin:
        q = q.filter(Scan.user_id == user.id)
    return q


def get_scan_for_view(db: Session, user: User, scan_id: int) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None or (scan.user_id != user.id and not user.is_admin):
        raise HTTPException(status_code=404, detail="Scan not found.")
    return scan


def get_scan_for_control(db: Session, user: User, scan_id: int) -> Scan:
    """Cancel/delete: the owner or an admin."""
    return get_scan_for_view(db, user, scan_id)
