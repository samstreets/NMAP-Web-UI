"""Exit (VPN / proxy) management."""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from scanner_common.config import get_settings
from scanner_common.crypto import decrypt_json, encrypt_json
from scanner_common.exitconf import (
    MAX_CONFIG_BYTES,
    ConfigError,
    parse_openvpn,
    parse_proxy,
    parse_wireguard,
)
from scanner_common.models import (
    EXIT_OPENVPN,
    EXIT_DIRECT,
    EXIT_PROXY,
    EXIT_TYPES,
    EXIT_WIREGUARD,
    JOB_QUEUED,
    JOB_WAITING,
    JOB_RUNNING,
    JOB_TEST,
    VIS_PRIVATE,
    VIS_SHARED,
    Exit,
    ScanJob,
    User,
    utcnow,
)

from ..audit import audit
from ..authz import can_edit_exit, get_exit_for_edit, get_exit_for_use, visible_exits
from ..database import get_db
from ..deps import csrf_protect, current_user, render, require_admin
from ..directexit import restore_direct_exit
from ..security import client_ip

router = APIRouter(prefix="/exits", dependencies=[Depends(csrf_protect)])


async def _read_config(text: str | None, upload: UploadFile | None) -> str | None:
    if upload is not None and upload.filename:
        data = await upload.read(MAX_CONFIG_BYTES + 1)
        if len(data) > MAX_CONFIG_BYTES:
            raise ConfigError("Uploaded file is too large (max 64 KiB).")
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            raise ConfigError("Uploaded file must be UTF-8 text.") from None
    if text and text.strip():
        return text
    return None


def _clean_meta(name: str, notes: str) -> tuple[str, str]:
    name = (name or "").strip()
    notes = (notes or "").strip()
    if not 1 <= len(name) <= 64:
        raise ConfigError("Name must be 1-64 characters.")
    if len(notes) > 255:
        raise ConfigError("Notes must be at most 255 characters.")
    if any(ord(c) < 32 for c in name + notes):
        raise ConfigError("Name/notes contain control characters.")
    return name, notes


def _build_config(
    exit_type: str,
    config_text: str | None,
    existing: dict | None,
    *,
    ovpn_username: str,
    ovpn_password: str,
    proxy_scheme: str,
    proxy_host: str,
    proxy_port: str,
    proxy_username: str,
    proxy_password: str,
) -> tuple[dict, dict, list[str]]:
    """Return (secret_config, preview, warnings). Raises ConfigError."""
    if exit_type == EXIT_WIREGUARD:
        if config_text is None:
            if existing is None:
                raise ConfigError("Paste or upload a WireGuard .conf file.")
            from scanner_common.exitconf import WireGuardConfig

            wg = WireGuardConfig.from_dict(existing["wg"])
        else:
            wg = parse_wireguard(config_text)
        return {"wg": wg.to_dict()}, wg.preview(), wg.warnings

    if exit_type == EXIT_OPENVPN:
        if config_text is None:
            if existing is None:
                raise ConfigError("Upload an OpenVPN .ovpn file.")
            ov_text = existing["ovpn"]
            ov = parse_openvpn(ov_text)
        else:
            ov = parse_openvpn(config_text)
        username = (ovpn_username or "").strip() or (existing or {}).get("username") or None
        password = ovpn_password or (existing or {}).get("password") or None
        if ov.needs_auth and (not username or not password):
            raise ConfigError("This config uses auth-user-pass: enter a username and password.")
        for v in (username, password):
            if v and (len(v) > 255 or any(ord(c) < 32 for c in v)):
                raise ConfigError("Username/password must be at most 255 printable characters.")
        secret = {"ovpn": ov.text, "username": username if ov.needs_auth else None, "password": password if ov.needs_auth else None}
        return secret, ov.preview(username if ov.needs_auth else None), ov.warnings

    if exit_type == EXIT_PROXY:
        password = proxy_password or ((existing or {}).get("password") if proxy_username.strip() else None)
        px = parse_proxy(proxy_scheme, proxy_host, proxy_port, proxy_username, password)
        return px.to_dict(), px.preview(), []

    raise ConfigError("Unknown exit type.")


def _form_ctx(**kw):
    ctx = {"types": EXIT_TYPES}
    ctx.update(kw)
    return ctx


@router.get("")
def list_exits(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    exits = visible_exits(db, user).order_by(Exit.visibility.desc(), Exit.name).all()
    previews = {e.id: json.loads(e.preview_json or "{}") for e in exits}
    editable = {e.id: can_edit_exit(user, e) for e in exits}
    direct_missing = (user.is_admin and get_settings().direct_exit
                      and db.query(Exit.id).filter(Exit.type == EXIT_DIRECT).first() is None)
    return render(request, "exits/list.html", exits=exits, previews=previews, editable=editable, me=user,
                  direct_missing=direct_missing)


@router.post("/direct/restore")
def restore_direct(request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    ex = restore_direct_exit(db)
    if ex is None:
        raise HTTPException(status_code=400, detail="The Direct exit is disabled (DIRECT_EXIT=false).")
    audit(db, "exit.direct_restored", actor=admin, ip=client_ip(request), target_type="exit", target_id=ex.id)
    db.commit()
    return RedirectResponse(f"/exits?notice=exit_saved#exit-{ex.id}", status_code=303)


@router.get("/new")
def new_exit(request: Request, type: str = EXIT_WIREGUARD, user: User = Depends(current_user)):
    if type not in EXIT_TYPES:
        type = EXIT_WIREGUARD
    return render(request, "exits/form.html", **_form_ctx(exit=None, exit_type=type, me=user, proxy={}))


@router.post("")
async def create_exit(
    request: Request,
    exit_type: str = Form(...),
    name: str = Form(...),
    notes: str = Form(""),
    visibility: str = Form(VIS_PRIVATE),
    config_text: str = Form(""),
    config_file: UploadFile | None = File(None),
    ovpn_username: str = Form(""),
    ovpn_password: str = Form(""),
    proxy_scheme: str = Form("socks5"),
    proxy_host: str = Form(""),
    proxy_port: str = Form(""),
    proxy_username: str = Form(""),
    proxy_password: str = Form(""),
    full_scan: str = Form(""),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    if exit_type not in EXIT_TYPES:
        raise HTTPException(status_code=400, detail="Unknown exit type.")
    if visibility not in (VIS_PRIVATE, VIS_SHARED):
        raise HTTPException(status_code=400, detail="Invalid visibility.")
    if visibility == VIS_SHARED and not user.is_admin:
        raise HTTPException(status_code=403, detail="Only admins can create shared exits.")
    proxy_form = {"scheme": proxy_scheme, "host": proxy_host, "port": proxy_port, "username": proxy_username}
    try:
        name, notes = _clean_meta(name, notes)
        text = await _read_config(config_text, config_file)
        secret, preview, warnings = _build_config(
            exit_type, text, None,
            ovpn_username=ovpn_username, ovpn_password=ovpn_password,
            proxy_scheme=proxy_scheme, proxy_host=proxy_host, proxy_port=proxy_port,
            proxy_username=proxy_username, proxy_password=proxy_password,
        )
    except ConfigError as exc:
        # never echo the submitted config/password back into the page
        return render(request, "exits/form.html", status_code=400, error=str(exc),
                      **_form_ctx(exit=None, exit_type=exit_type, me=user, name=name, notes=notes, proxy=proxy_form,
                                  full_scan=bool(full_scan)))
    preview["_warnings"] = warnings
    ex = Exit(
        owner_id=user.id, name=name, notes=notes, type=exit_type, visibility=visibility, full_scan=bool(full_scan),
        config_enc=encrypt_json(secret), preview_json=json.dumps(preview),
    )
    db.add(ex)
    db.flush()
    audit(db, "exit.created", actor=user, ip=client_ip(request), target_type="exit", target_id=ex.id,
          detail={"name": name, "type": exit_type, "visibility": visibility, "full_scan": bool(full_scan)})
    db.commit()
    return RedirectResponse(f"/exits?notice=exit_saved#exit-{ex.id}", status_code=303)


@router.get("/{exit_id}/edit")
def edit_exit_form(exit_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ex = get_exit_for_edit(db, user, exit_id)
    if ex.type == EXIT_DIRECT:
        raise HTTPException(status_code=400, detail="The Direct exit has no settings to edit.")
    proxy = {}
    if ex.type == EXIT_PROXY:
        d = decrypt_json(ex.config_enc)
        proxy = {"scheme": d.get("scheme"), "host": d.get("host"), "port": d.get("port"), "username": d.get("username") or ""}
    preview = json.loads(ex.preview_json or "{}")
    return render(request, "exits/form.html", **_form_ctx(exit=ex, exit_type=ex.type, me=user, name=ex.name, notes=ex.notes, proxy=proxy, preview=preview,
                                                         full_scan=ex.full_scan))


@router.post("/{exit_id}")
async def update_exit(
    exit_id: int,
    request: Request,
    name: str = Form(...),
    notes: str = Form(""),
    visibility: str = Form(VIS_PRIVATE),
    config_text: str = Form(""),
    config_file: UploadFile | None = File(None),
    ovpn_username: str = Form(""),
    ovpn_password: str = Form(""),
    proxy_scheme: str = Form("socks5"),
    proxy_host: str = Form(""),
    proxy_port: str = Form(""),
    proxy_username: str = Form(""),
    proxy_password: str = Form(""),
    full_scan: str = Form(""),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    ex = get_exit_for_edit(db, user, exit_id)
    if ex.type == EXIT_DIRECT:
        raise HTTPException(status_code=400, detail="The Direct exit has no settings to edit.")
    if visibility not in (VIS_PRIVATE, VIS_SHARED):
        raise HTTPException(status_code=400, detail="Invalid visibility.")
    if visibility != ex.visibility and not user.is_admin:
        raise HTTPException(status_code=403, detail="Only admins can change sharing.")
    proxy_form = {"scheme": proxy_scheme, "host": proxy_host, "port": proxy_port, "username": proxy_username}
    try:
        name, notes = _clean_meta(name, notes)
        text = await _read_config(config_text, config_file)
        existing = decrypt_json(ex.config_enc)
        secret, preview, warnings = _build_config(
            ex.type, text, existing,
            ovpn_username=ovpn_username, ovpn_password=ovpn_password,
            proxy_scheme=proxy_scheme, proxy_host=proxy_host, proxy_port=proxy_port,
            proxy_username=proxy_username, proxy_password=proxy_password,
        )
    except ConfigError as exc:
        return render(request, "exits/form.html", status_code=400, error=str(exc),
                      **_form_ctx(exit=ex, exit_type=ex.type, me=user, name=name, notes=notes, proxy=proxy_form,
                                  preview=json.loads(ex.preview_json or "{}"), full_scan=bool(full_scan)))
    config_changed = secret != existing
    preview["_warnings"] = warnings
    changes = {k: v for k, v in (("name", name != ex.name), ("notes", notes != ex.notes), ("visibility", visibility != ex.visibility),
                                          ("full_scan", bool(full_scan) != ex.full_scan), ("config", config_changed)) if v}
    ex.name, ex.notes, ex.visibility, ex.full_scan = name, notes, visibility, bool(full_scan)
    ex.config_enc = encrypt_json(secret)
    ex.preview_json = json.dumps(preview)
    ex.updated_at = utcnow()
    if config_changed:
        ex.last_test_at = ex.last_test_ok = ex.last_test_ip = ex.last_test_country = None
        ex.last_test_country_code = ex.last_test_asn = ex.last_test_same_as_host = ex.last_test_error = None
    audit(db, "exit.updated", actor=user, ip=client_ip(request), target_type="exit", target_id=ex.id,
          detail={"name": name, "changed": sorted(changes)})
    db.commit()
    return RedirectResponse(f"/exits?notice=exit_saved#exit-{ex.id}", status_code=303)


@router.post("/{exit_id}/delete")
def delete_exit(exit_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ex = get_exit_for_edit(db, user, exit_id)
    audit(db, "exit.deleted", actor=user, ip=client_ip(request), target_type="exit", target_id=ex.id, detail={"name": ex.name, "type": ex.type})
    # cancel jobs that have not started yet
    db.query(ScanJob).filter(ScanJob.exit_id == ex.id, ScanJob.status.in_((JOB_QUEUED, JOB_WAITING))).update(
        {ScanJob.status: "cancelled", ScanJob.error: "exit deleted", ScanJob.finished_at: utcnow()}, synchronize_session=False)
    db.query(ScanJob).filter(ScanJob.exit_id == ex.id, ScanJob.status == JOB_RUNNING).update(
        {ScanJob.cancel_requested: True}, synchronize_session=False)
    db.delete(ex)
    db.commit()
    return RedirectResponse("/exits?notice=exit_deleted", status_code=303)


def _latest_test(db: Session, exit_id: int) -> ScanJob | None:
    return db.query(ScanJob).filter(ScanJob.exit_id == exit_id, ScanJob.kind == JOB_TEST).order_by(ScanJob.id.desc()).first()


@router.post("/{exit_id}/test")
def test_exit(exit_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ex = get_exit_for_use(db, user, exit_id)
    job = _latest_test(db, ex.id)
    if job is None or job.status not in (JOB_QUEUED, JOB_RUNNING):
        job = ScanJob(kind=JOB_TEST, exit_id=ex.id, requested_by=user.id, exit_name=ex.name, exit_type=ex.type,
                      timeout_s=get_settings().exit_test_timeout_s)
        db.add(job)
        db.flush()
        audit(db, "exit.tested", actor=user, ip=client_ip(request), target_type="exit", target_id=ex.id)
        db.commit()
    return render(request, "exits/_test_status.html", ex=ex, job=job)


@router.get("/{exit_id}/test-status")
def test_status(exit_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ex = get_exit_for_use(db, user, exit_id)
    return render(request, "exits/_test_status.html", ex=ex, job=_latest_test(db, ex.id))
