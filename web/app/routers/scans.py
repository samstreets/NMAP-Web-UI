"""Scans: create, live progress (SSE), results matrix, history, compare, export."""
from __future__ import annotations

import asyncio
import json

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse, Response, StreamingResponse
from sqlalchemy.orm import Session

from scanner_common.config import get_settings
from scanner_common.diff import filter_rows
from scanner_common.models import (
    EXIT_DIRECT,
    JOB_CANCELLED,
    JOB_FINAL,
    JOB_QUEUED,
    JOB_RUNNING,
    JOB_SCAN,
    JOB_WAITING,
    SCAN_QUEUED,
    Exit,
    JobEvent,
    Scan,
    ScanJob,
    User,
    utcnow,
)
from scanner_common.scanstatus import FINAL_SCAN_STATES, refresh_scan_status
from scanner_common.validators import (
    PORT_PRESETS,
    TIMING_PRESETS,
    ValidationError,
    format_port_ranges,
    parse_port_list,
    validate_target,
    validate_timing,
)

from .. import database
from ..audit import audit
from ..authz import get_exit_for_use, get_scan_for_control, get_scan_for_view, visible_exits, visible_scans
from ..database import get_db
from ..deps import auth_ctx, csrf_protect, current_user, render
from ..results import compare_matrix, scan_csv, scan_json, scan_matrix
from ..security import client_ip
from ..sessions import session_valid

router = APIRouter(prefix="/scans", dependencies=[Depends(csrf_protect)])

ACK_TEXT = "I own this IP or have permission to scan it"
MAX_EXITS_PER_SCAN = 20


def _form_page(request: Request, db: Session, user: User, status_code: int = 200, **kw):
    s = get_settings()
    exits = visible_exits(db, user).order_by(Exit.name).all()
    if not s.direct_exit:
        exits = [e for e in exits if e.type != EXIT_DIRECT]
    # Direct is ticked by default, and two-stage is on: VPN/proxy exits then only re-check the ports Direct
    # found open, which keeps their traffic small (VPN providers block keys that port-scan through them).
    default_form = {"exit_ids": [e.id for e in exits if e.type == EXIT_DIRECT], "two_stage": True}
    ctx = dict(exits=exits, timings=TIMING_PRESETS, ack_text=ACK_TEXT, default_timeout=s.scan_timeout_s // 60,
               max_timeout=s.scan_timeout_max_s // 60, form=default_form)
    prefill = kw.pop("prefill_target", "")
    if prefill:
        ctx["form"] = {**default_form, "target": prefill}
    ctx.update(kw)
    return render(request, "scans/new.html", status_code=status_code, **ctx)


@router.get("/new")
def new_scan(request: Request, target: str = Query(""), user: User = Depends(current_user), db: Session = Depends(get_db)):
    if target.strip():
        return _form_page(request, db, user, prefill_target=target.strip()[:45])
    return _form_page(request, db, user)


@router.post("")
def create_scan(
    request: Request,
    target: str = Form(...),
    exit_ids: list[int] = Form([]),
    port_preset: str = Form("all"),
    custom_ports: str = Form(""),
    timing: str = Form("T4"),
    service_detection: str = Form(""),
    udp: str = Form(""),
    timeout_minutes: int = Form(0),
    two_stage: str = Form(""),
    stage2_extra_ports: str = Form(""),
    ack: str = Form(""),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    s = get_settings()
    form = dict(target=target, exit_ids=exit_ids, port_preset=port_preset, custom_ports=custom_ports, timing=timing,
                service_detection=bool(service_detection), udp=bool(udp), timeout_minutes=timeout_minutes,
                two_stage=bool(two_stage), stage2_extra_ports=stage2_extra_ports)
    try:
        if ack != "yes":
            raise ValidationError("You must confirm that you own the target or have permission to scan it.")
        target_ip = validate_target(target, s.allow_private)
        if port_preset not in PORT_PRESETS:
            raise ValidationError("Invalid port preset.")
        ports = format_port_ranges(parse_port_list(custom_ports)) if port_preset == "custom" else ""
        timing = validate_timing(timing)
        ids = list(dict.fromkeys(exit_ids))
        if not ids:
            raise ValidationError("Choose at least one exit.")
        if len(ids) > MAX_EXITS_PER_SCAN:
            raise ValidationError(f"At most {MAX_EXITS_PER_SCAN} exits per scan.")
        timeout_s = s.scan_timeout_s if timeout_minutes <= 0 else min(timeout_minutes * 60, s.scan_timeout_max_s)
        extra = ""
        if two_stage and stage2_extra_ports.strip():
            try:
                extra = format_port_ranges(parse_port_list(stage2_extra_ports))
            except ValidationError as exc:
                raise ValidationError(f"Extra ports for stage 2: {exc}") from None
    except ValidationError as exc:
        return _form_page(request, db, user, status_code=400, error=str(exc), form=form)

    exits = [get_exit_for_use(db, user, i) for i in ids]  # 404 for anything not visible
    if not s.direct_exit and any(e.type == EXIT_DIRECT for e in exits):
        return _form_page(request, db, user, status_code=400, error="The Direct exit is disabled (DIRECT_EXIT=false).", form=form)
    def stage_one(e) -> bool:  # Direct, and exits marked "always scan all ports", scan the full selection
        return e.type == EXIT_DIRECT or e.full_scan

    if two_stage and all(stage_one(e) for e in exits):
        two_stage, extra = "", ""  # nothing left for a second stage to do
    if two_stage and not any(e.type == EXIT_DIRECT for e in exits):
        return _form_page(request, db, user, status_code=400, form=form,
                          error="A two-stage scan needs the Direct exit ticked: it finds the open ports the other exits then check.")
    now = utcnow()
    scan = Scan(
        user_id=user.id, target_ip=target_ip, port_preset=port_preset, custom_ports=ports, timing=timing,
        service_detection=bool(service_detection), udp=bool(udp), timeout_s=timeout_s,
        two_stage=bool(two_stage), stage2_extra_ports=extra,
        ack_permission=True, ack_text=ACK_TEXT, ack_at=now, ack_ip=client_ip(request), status=SCAN_QUEUED,
    )
    db.add(scan)
    db.flush()
    for ex in exits:
        stage2 = bool(two_stage) and not stage_one(ex)
        db.add(ScanJob(kind=JOB_SCAN, scan_id=scan.id, exit_id=ex.id, requested_by=user.id, exit_name=ex.name,
                       exit_type=ex.type, exit_country=ex.last_test_country or "", timeout_s=timeout_s,
                       stage=2 if stage2 else 1, status=JOB_WAITING if stage2 else JOB_QUEUED))
    audit(db, "scan.started", actor=user, ip=client_ip(request), target_type="scan", target_id=scan.id,
          detail={"target": target_ip, "exits": [e.name for e in exits], "ports": port_preset if port_preset != "custom" else ports,
                  "timing": timing, "udp": bool(udp), "sV": bool(service_detection), "ack": ACK_TEXT,
                  "two_stage": bool(two_stage), "stage2_extra_ports": extra})
    db.commit()
    return RedirectResponse(f"/scans/{scan.id}", status_code=303)


@router.get("")
def history(
    request: Request,
    target: str = Query(""),
    page: int = Query(1, ge=1, le=10000),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    per_page = 50
    q = visible_scans(db, user)
    if target:
        q = q.filter(Scan.target_ip == target.strip()[:64])
    total = q.count()
    scans = q.order_by(Scan.id.desc()).offset((page - 1) * per_page).limit(per_page).all()
    return render(request, "scans/history.html", scans=scans, page=page, total=total, per_page=per_page, target=target, me=user)


@router.get("/compare")
def compare(
    request: Request,
    id: list[int] = Query([]),
    diff: int = Query(0),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    if len(id) != 2:
        raise HTTPException(status_code=400, detail="Select exactly two scans to compare.")
    a = get_scan_for_view(db, user, id[0])
    b = get_scan_for_view(db, user, id[1])
    m = compare_matrix(a, b)
    return render(request, "scans/compare.html", a=a, b=b, matrix=m, rows=filter_rows(m, bool(diff)), diff=bool(diff))


@router.get("/{scan_id}")
def scan_detail(scan_id: int, request: Request, diff: int = Query(0), user: User = Depends(current_user), db: Session = Depends(get_db)):
    scan = get_scan_for_view(db, user, scan_id)
    m = scan_matrix(scan)
    return render(request, "scans/detail.html", scan=scan, matrix=m, rows=filter_rows(m, bool(diff)), diff=bool(diff),
                  final=scan.status in FINAL_SCAN_STATES)


@router.get("/{scan_id}/matrix")
def scan_matrix_partial(scan_id: int, request: Request, diff: int = Query(0), user: User = Depends(current_user), db: Session = Depends(get_db)):
    scan = get_scan_for_view(db, user, scan_id)
    m = scan_matrix(scan)
    return render(request, "scans/_matrix.html", scan=scan, matrix=m, rows=filter_rows(m, bool(diff)), diff=bool(diff))


@router.post("/{scan_id}/cancel")
def cancel_scan(scan_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    scan = get_scan_for_control(db, user, scan_id)
    if scan.status not in FINAL_SCAN_STATES:
        scan.cancel_requested = True
        now = utcnow()
        for j in scan.jobs:
            if j.status in (JOB_QUEUED, JOB_WAITING):
                j.status, j.finished_at, j.error = JOB_CANCELLED, now, "cancelled before start"
            elif j.status == JOB_RUNNING:
                j.cancel_requested = True
        db.flush()
        refresh_scan_status(db, scan.id)
        audit(db, "scan.cancelled", actor=user, ip=client_ip(request), target_type="scan", target_id=scan.id)
        db.commit()
    return RedirectResponse(f"/scans/{scan.id}?notice=scan_cancelled", status_code=303)


@router.post("/{scan_id}/delete")
def delete_scan(scan_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    scan = get_scan_for_control(db, user, scan_id)
    if scan.status not in FINAL_SCAN_STATES:
        raise HTTPException(status_code=400, detail="Cancel the scan before deleting it.")
    audit(db, "scan.deleted", actor=user, ip=client_ip(request), target_type="scan", target_id=scan.id, detail={"target": scan.target_ip})
    db.delete(scan)
    db.commit()
    return RedirectResponse("/scans", status_code=303)


@router.get("/{scan_id}/export.csv")
def export_csv(scan_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    scan = get_scan_for_view(db, user, scan_id)
    body = scan_csv(scan, scan_matrix(scan))
    return Response(body, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="scan-{scan.id}.csv"'})


@router.get("/{scan_id}/export.json")
def export_json(scan_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    scan = get_scan_for_view(db, user, scan_id)
    body = json.dumps(scan_json(scan, scan_matrix(scan)), indent=2)
    return Response(body, media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="scan-{scan.id}.json"'})


# ------------------------------------------------------------------------------- SSE


def _snapshot(scan_id: int, after_event: int, session_id: int):
    db = database.session_factory()()
    try:
        from scanner_common.models import UserSession

        sess = db.get(UserSession, session_id)
        if sess is None or not session_valid(sess):
            return None
        scan = db.get(Scan, scan_id)
        if scan is None:
            return None
        jobs = [
            {"job_id": j.id, "status": j.status, "progress": round(j.progress or 0, 1), "exit_ip": j.exit_ip, "error": j.error, "exit": j.exit_name}
            for j in db.query(ScanJob).filter(ScanJob.scan_id == scan_id).order_by(ScanJob.id).all()
        ]
        names = {j["job_id"]: j["exit"] for j in jobs}
        events = (
            db.query(JobEvent).filter(JobEvent.scan_id == scan_id, JobEvent.id > after_event).order_by(JobEvent.id).limit(500).all()
        )
        evs = [{"id": e.id, "at": e.at.strftime("%H:%M:%S"), "exit": names.get(e.job_id, "?"), "message": e.message} for e in events]
        return {"status": scan.status, "jobs": jobs, "events": evs}
    finally:
        db.close()


@router.get("/{scan_id}/events")
async def scan_events(scan_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    get_scan_for_view(db, user, scan_id)  # authorization check
    db.close()
    ctx = auth_ctx(request)
    try:
        last_id = int(request.headers.get("last-event-id") or 0)
    except ValueError:
        last_id = 0

    async def stream():
        nonlocal last_id
        sent_jobs: dict[int, tuple] = {}
        sent_status = None
        idle = 0
        yield "retry: 3000\n\n"
        while True:
            if await request.is_disconnected():
                return
            snap = await asyncio.to_thread(_snapshot, scan_id, last_id, ctx.session_id)
            if snap is None:
                yield "event: scan\ndata: " + json.dumps({"status": "unavailable", "final": True}) + "\n\n"
                return
            out = []
            for e in snap["events"]:
                last_id = e["id"]
                out.append(f"id: {e['id']}\nevent: log\ndata: {json.dumps(e)}\n\n")
            for j in snap["jobs"]:
                key = (j["status"], j["progress"], j["exit_ip"], j["error"])
                if sent_jobs.get(j["job_id"]) != key:
                    out.append(f"event: job\ndata: {json.dumps(j)}\n\n")
                    if j["status"] in JOB_FINAL and (sent_jobs.get(j["job_id"]) or ("",))[0] not in JOB_FINAL:
                        out.append(f"event: jobdone\ndata: {json.dumps({'job_id': j['job_id']})}\n\n")
                    sent_jobs[j["job_id"]] = key
            final = snap["status"] in FINAL_SCAN_STATES
            if snap["status"] != sent_status or final:
                sent_status = snap["status"]
                out.append(f"event: scan\ndata: {json.dumps({'status': snap['status'], 'final': final})}\n\n")
            if out:
                idle = 0
                yield "".join(out)
            if final:
                return
            idle += 1
            if idle % 15 == 0:
                yield ": keepalive\n\n"
            await asyncio.sleep(1)

    return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})
