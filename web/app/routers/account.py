"""Self-service account management: password, recovery codes, sessions."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from scanner_common.models import User, UserSession

from .. import totp
from ..audit import audit
from ..database import get_db
from ..deps import auth_ctx, csrf_protect, current_user, current_user_allow_pw_change, render
from ..security import client_ip, hash_password, password_problems, verify_password
from ..sessions import active_sessions, revoke, revoke_all

router = APIRouter(prefix="/account", dependencies=[Depends(csrf_protect)])


@router.get("")
def account_page(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ctx = auth_ctx(request)
    return render(
        request,
        "account/index.html",
        user=user,
        sessions=active_sessions(db, user.id),
        current_session_id=ctx.session_id if ctx else None,
        remaining_codes=totp.remaining_recovery_codes(db, user),
    )


@router.get("/password")
def password_form(request: Request, user: User = Depends(current_user_allow_pw_change)):
    return render(request, "account/password.html", forced=user.must_change_password)


@router.post("/password")
def password_submit(
    request: Request,
    current_password: str = Form(...),
    new_password: str = Form(...),
    new_password2: str = Form(...),
    user: User = Depends(current_user_allow_pw_change),
    db: Session = Depends(get_db),
):
    ip = client_ip(request)
    if not verify_password(user.password_hash, current_password):
        audit(db, "password.change_failure", actor=user, ip=ip)
        db.commit()
        return render(request, "account/password.html", status_code=400, error="Current password is incorrect.", forced=user.must_change_password)
    if new_password != new_password2:
        return render(request, "account/password.html", status_code=400, error="New passwords do not match.", forced=user.must_change_password)
    if new_password == current_password:
        return render(request, "account/password.html", status_code=400, error="Choose a password different from the current one.", forced=user.must_change_password)
    problems = password_problems(new_password, user.username)
    if problems:
        return render(request, "account/password.html", status_code=400, error=" ".join(problems), forced=user.must_change_password)
    user.password_hash = hash_password(new_password)
    user.must_change_password = False
    ctx = auth_ctx(request)
    revoke_all(db, user.id, except_id=ctx.session_id if ctx else None)
    audit(db, "password.changed", actor=user, ip=ip, target_type="user", target_id=user.id)
    db.commit()
    return RedirectResponse("/account?notice=pw_changed", status_code=303)


@router.post("/recovery-codes")
def regenerate_codes(request: Request, current_password: str = Form(...), user: User = Depends(current_user), db: Session = Depends(get_db)):
    if not verify_password(user.password_hash, current_password):
        audit(db, "2fa.recovery_regenerate_failure", actor=user, ip=client_ip(request))
        db.commit()
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    codes = totp.generate_recovery_codes(db, user)
    audit(db, "2fa.recovery_codes_regenerated", actor=user, ip=client_ip(request))
    db.commit()
    return render(request, "auth/recovery_codes.html", codes=codes, next_url="/account")


@router.post("/sessions/logout-all")
def logout_all(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ctx = auth_ctx(request)
    n = revoke_all(db, user.id, except_id=ctx.session_id if ctx else None)
    audit(db, "sessions.revoked_all", actor=user, ip=client_ip(request), detail={"count": n})
    db.commit()
    return RedirectResponse("/account?notice=logged_out_all", status_code=303)


@router.post("/sessions/{session_id}/revoke")
def revoke_one(session_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    s = db.get(UserSession, session_id)
    if s is None or s.user_id != user.id:
        raise HTTPException(status_code=404, detail="Not found.")
    revoke(db, s)
    audit(db, "session.revoked", actor=user, ip=client_ip(request), target_type="session", target_id=s.id)
    db.commit()
    return RedirectResponse("/account", status_code=303)
