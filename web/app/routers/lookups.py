"""IP address lookup: geolocation, network provider (ASN / ISP), RDAP registration and reverse DNS.

The web app only queues a lookup and shows the result; the worker does the network requests.
"""
from __future__ import annotations

import datetime as dt
import json

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from scanner_common.config import get_settings
from scanner_common.iplookup import LookupInputError, classify, flag_emoji, normalise_ip
from scanner_common.models import LOOKUP_DONE, LOOKUP_PENDING, IpLookup, User, utcnow

from ..audit import audit
from ..database import get_db
from ..deps import csrf_protect, current_user, render
from ..security import client_ip

router = APIRouter(prefix="/lookup", dependencies=[Depends(csrf_protect)])

HISTORY_SIZE = 25


def _geo_of(lk: IpLookup) -> dict:
    try:
        g = json.loads(lk.result_json or "{}").get("geo")
    except (ValueError, AttributeError):
        return {}
    return g if isinstance(g, dict) else {}


def _history(db: Session, user: User) -> list[tuple[IpLookup, dict]]:
    rows = db.query(IpLookup).filter(IpLookup.user_id == user.id).order_by(IpLookup.id.desc()).limit(HISTORY_SIZE).all()
    return [(lk, _geo_of(lk)) for lk in rows]


def _form_page(request: Request, db: Session, user: User, status_code: int = 200, **kw):
    s = get_settings()
    ctx = dict(history=_history(db, user), ip=kw.pop("ip", ""),
               sources_enabled=bool(s.lookup_api_url or s.lookup_rdap_url or s.lookup_reverse_dns))
    ctx.update(kw)
    return render(request, "lookup/index.html", status_code=status_code, **ctx)


def _get_lookup(db: Session, user: User, lookup_id: int) -> IpLookup:
    lk = db.get(IpLookup, lookup_id)
    if lk is None or (lk.user_id != user.id and not user.is_admin):
        raise HTTPException(status_code=404, detail="Lookup not found.")
    return lk


def _view(lk: IpLookup) -> dict:
    try:
        r = json.loads(lk.result_json or "{}")
    except ValueError:
        r = {}
    if not isinstance(r, dict):
        r = {}
    geo = r.get("geo") or {}
    lat, lon = geo.get("latitude"), geo.get("longitude")
    map_url = ""
    if isinstance(lat, (int, float)) and isinstance(lon, (int, float)):
        map_url = f"https://www.openstreetmap.org/?mlat={lat:.4f}&mlon={lon:.4f}#map=10/{lat:.4f}/{lon:.4f}"
    return {
        "r": r,
        "local": r.get("local") or classify(lk.ip),
        "geo": geo,
        "rdap": r.get("rdap") or {},
        "dns": r.get("dns"),
        "flag": flag_emoji(geo.get("country_code", "")),
        "map_url": map_url,
        "warnings": r.get("warnings") or [],
        "raw": json.dumps(r, indent=2, sort_keys=True),
    }


def _result_ctx(lk: IpLookup) -> dict:
    pending = lk.status in LOOKUP_PENDING
    stuck = pending and lk.status == "queued" and lk.created_at < utcnow() - dt.timedelta(seconds=60)
    return {"lk": lk, "v": _view(lk), "pending": pending, "stuck": stuck}


@router.get("")
def lookup_page(request: Request, ip: str = Query(""), user: User = Depends(current_user), db: Session = Depends(get_db)):
    return _form_page(request, db, user, ip=ip.strip()[:64])


@router.post("")
def create_lookup(request: Request, ip: str = Form(...), refresh: str = Form(""),
                  user: User = Depends(current_user), db: Session = Depends(get_db)):
    s = get_settings()
    try:
        addr = normalise_ip(ip)
    except LookupInputError as exc:
        return _form_page(request, db, user, status_code=400, error=str(exc), ip=ip[:64])
    now = utcnow()
    local = classify(addr)

    if not local["is_global"]:
        # Private, reserved, documentation ... ranges: nothing to ask the internet about.
        lk = IpLookup(user_id=user.id, ip=addr, status=LOOKUP_DONE, result_json=json.dumps({"ip": addr, "local": local}),
                      started_at=now, finished_at=now)
        db.add(lk)
        db.commit()
        return RedirectResponse(f"/lookup/{lk.id}", status_code=303)

    if not refresh and s.lookup_cache_s > 0:
        cached = (db.query(IpLookup)
                  .filter(IpLookup.ip == addr, IpLookup.status == LOOKUP_DONE, IpLookup.from_cache.is_(False),
                          IpLookup.finished_at >= now - dt.timedelta(seconds=s.lookup_cache_s))
                  .order_by(IpLookup.id.desc()).first())
        if cached is not None:
            lk = IpLookup(user_id=user.id, ip=addr, status=LOOKUP_DONE, from_cache=True, result_json=cached.result_json,
                          started_at=cached.started_at, finished_at=cached.finished_at)
            db.add(lk)
            db.commit()
            return RedirectResponse(f"/lookup/{lk.id}", status_code=303)

    if not (s.lookup_api_url or s.lookup_rdap_url or s.lookup_reverse_dns):
        return _form_page(request, db, user, status_code=400, ip=addr,
                          error="IP lookups are disabled: LOOKUP_API_URL and LOOKUP_RDAP_URL are empty and LOOKUP_REVERSE_DNS is false.")

    recent = (db.query(IpLookup)
              .filter(IpLookup.user_id == user.id, IpLookup.from_cache.is_(False),
                      IpLookup.created_at >= now - dt.timedelta(seconds=60))
              .count())
    if s.lookup_rate_per_min > 0 and recent >= s.lookup_rate_per_min:
        return _form_page(request, db, user, status_code=429, ip=addr,
                          error=f"Too many lookups: at most {s.lookup_rate_per_min} a minute. Wait a moment and try again.")

    lk = IpLookup(user_id=user.id, ip=addr)
    db.add(lk)
    db.flush()
    audit(db, "ip.lookup", actor=user, ip=client_ip(request), target_type="lookup", target_id=lk.id, detail={"ip": addr})
    db.commit()
    return RedirectResponse(f"/lookup/{lk.id}", status_code=303)


@router.get("/{lookup_id}")
def lookup_detail(lookup_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    lk = _get_lookup(db, user, lookup_id)
    return render(request, "lookup/detail.html", **_result_ctx(lk))


@router.get("/{lookup_id}/result")
def lookup_result(lookup_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    lk = _get_lookup(db, user, lookup_id)
    return render(request, "lookup/_result.html", **_result_ctx(lk))


@router.post("/{lookup_id}/delete")
def delete_lookup(lookup_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    lk = _get_lookup(db, user, lookup_id)
    db.delete(lk)
    db.commit()
    return RedirectResponse("/lookup", status_code=303)
