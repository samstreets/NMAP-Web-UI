"""Admin: user management and the audit log."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from scanner_common.models import ROLE_ADMIN, ROLE_USER, AuditLog, Passkey, RecoveryCode, User

from .. import ratelimit
from ..audit import audit
from ..database import get_db
from ..deps import csrf_protect, render, require_admin
from ..security import client_ip, hash_password, password_problems
from ..sessions import revoke_all
from .auth import create_user

router = APIRouter(prefix="/admin", dependencies=[Depends(csrf_protect)])


def _get_user(db: Session, user_id: int) -> User:
    u = db.get(User, user_id)
    if u is None:
        raise HTTPException(status_code=404, detail="User not found.")
    return u


def _active_admins(db: Session) -> int:
    return db.query(User).filter(User.role == ROLE_ADMIN, User.is_active.is_(True)).count()


@router.get("/users")
def users_page(request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    users = db.query(User).order_by(User.username).all()
    locked = {u.id: ratelimit.is_locked(db, u.username) for u in users}
    return render(request, "admin/users.html", users=users, locked=locked, me=admin)


@router.post("/users")
def create_user_route(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    role: str = Form(ROLE_USER),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if role not in (ROLE_ADMIN, ROLE_USER):
        raise HTTPException(status_code=400, detail="Invalid role.")
    try:
        u = create_user(db, username, password, role, must_change=True)
    except ValueError as exc:
        users = db.query(User).order_by(User.username).all()
        return render(request, "admin/users.html", status_code=400, users=users, locked={}, me=admin, error=str(exc))
    audit(db, "user.created", actor=admin, ip=client_ip(request), target_type="user", target_id=u.id, detail={"username": u.username, "role": role})
    db.commit()
    return RedirectResponse("/admin/users?notice=user_created", status_code=303)


@router.post("/users/{user_id}/active")
def set_active(user_id: int, request: Request, active: str = Form(...), admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    u = _get_user(db, user_id)
    want = active == "1"
    if u.id == admin.id and not want:
        raise HTTPException(status_code=400, detail="You cannot disable your own account.")
    if not want and u.is_admin and _active_admins(db) <= 1:
        raise HTTPException(status_code=400, detail="Cannot disable the last active admin.")
    u.is_active = want
    if not want:
        revoke_all(db, u.id)
    audit(db, "user.enabled" if want else "user.disabled", actor=admin, ip=client_ip(request), target_type="user", target_id=u.id, detail={"username": u.username})
    db.commit()
    return RedirectResponse("/admin/users?notice=user_updated", status_code=303)


@router.post("/users/{user_id}/role")
def set_role(user_id: int, request: Request, role: str = Form(...), admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    u = _get_user(db, user_id)
    if role not in (ROLE_ADMIN, ROLE_USER):
        raise HTTPException(status_code=400, detail="Invalid role.")
    if u.is_admin and role != ROLE_ADMIN and _active_admins(db) <= 1:
        raise HTTPException(status_code=400, detail="Cannot demote the last active admin.")
    old = u.role
    u.role = role
    revoke_all(db, u.id)
    audit(db, "user.role_changed", actor=admin, ip=client_ip(request), target_type="user", target_id=u.id, detail={"from": old, "to": role})
    db.commit()
    return RedirectResponse("/admin/users?notice=user_updated", status_code=303)


@router.post("/users/{user_id}/delete")
def delete_user(user_id: int, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    u = _get_user(db, user_id)
    if u.id == admin.id:
        raise HTTPException(status_code=400, detail="You cannot delete your own account.")
    if u.is_admin and _active_admins(db) <= 1:
        raise HTTPException(status_code=400, detail="Cannot delete the last active admin.")
    name = u.username
    db.delete(u)
    audit(db, "user.deleted", actor=admin, ip=client_ip(request), target_type="user", target_id=user_id, detail={"username": name})
    db.commit()
    return RedirectResponse("/admin/users?notice=user_deleted", status_code=303)


@router.post("/users/{user_id}/reset-password")
def reset_password(user_id: int, request: Request, password: str = Form(...), admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    u = _get_user(db, user_id)
    problems = password_problems(password, u.username)
    if problems:
        raise HTTPException(status_code=400, detail=" ".join(problems))
    u.password_hash = hash_password(password)
    u.must_change_password = True
    revoke_all(db, u.id)
    audit(db, "user.password_reset", actor=admin, ip=client_ip(request), target_type="user", target_id=u.id, detail={"username": u.username})
    db.commit()
    return RedirectResponse("/admin/users?notice=user_updated", status_code=303)


@router.post("/users/{user_id}/reset-2fa")
def reset_2fa(user_id: int, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    u = _get_user(db, user_id)
    u.totp_secret_enc = None
    u.totp_enabled = False
    u.totp_last_step = None
    db.query(RecoveryCode).filter(RecoveryCode.user_id == u.id).delete()
    db.query(Passkey).filter(Passkey.user_id == u.id).delete()
    revoke_all(db, u.id)
    audit(db, "2fa.reset_by_admin", actor=admin, ip=client_ip(request), target_type="user", target_id=u.id, detail={"username": u.username})
    db.commit()
    return RedirectResponse("/admin/users?notice=totp_reset", status_code=303)


@router.get("/audit")
def audit_page(
    request: Request,
    action: str = Query(""),
    actor: str = Query(""),
    page: int = Query(1, ge=1, le=10000),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    per_page = 100
    q = db.query(AuditLog)
    if action:
        q = q.filter(AuditLog.action.like(f"{action[:64]}%"))
    if actor:
        q = q.filter(AuditLog.actor_name == actor[:64].lower())
    total = q.count()
    rows = q.order_by(AuditLog.id.desc()).offset((page - 1) * per_page).limit(per_page).all()
    return render(request, "admin/audit.html", rows=rows, page=page, total=total, per_page=per_page, action=action, actor=actor)
