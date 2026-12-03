"""Geolocation of an exit's public IP: none, an HTTP API (queried through the exit), or a local GeoLite2 DB."""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Awaitable, Callable

from scanner_common.config import Settings

log = logging.getLogger("worker.geo")


@dataclass
class GeoInfo:
    country: str = ""
    country_code: str = ""
    asn: str = ""


def parse_geo_json(body: str) -> GeoInfo:
    """Accept the common shapes (ipapi.co, ip-api.com, ipinfo.io, ipwho.is)."""
    try:
        d = json.loads(body)
    except ValueError:
        return GeoInfo()
    if not isinstance(d, dict):
        return GeoInfo()
    country = d.get("country_name") or d.get("country") or ""
    code = d.get("country_code") or d.get("countryCode") or ""
    if isinstance(country, str) and len(country) == 2 and not code:  # ipinfo.io returns a code in "country"
        code = country
    asn = d.get("asn") or d.get("as") or ""
    org = d.get("org") or d.get("isp") or ""
    if isinstance(d.get("connection"), dict):  # ipwho.is
        asn = asn or f"AS{d['connection'].get('asn', '')}"
        org = org or d["connection"].get("org", "")
    if asn and org and str(org) not in str(asn):
        asn = f"{asn} {org}"
    elif not asn:
        asn = org
    return GeoInfo(country=str(country)[:64], country_code=str(code)[:8], asn=str(asn)[:128])


def geolite_lookup(ip: str, settings: Settings) -> GeoInfo:
    import maxminddb

    info = GeoInfo()
    try:
        with maxminddb.open_database(settings.geolite_country_db) as db:
            rec = db.get(ip) or {}
            c = rec.get("country") or rec.get("registered_country") or {}
            info.country = (c.get("names") or {}).get("en", "")
            info.country_code = c.get("iso_code", "")
    except (FileNotFoundError, ValueError) as exc:
        log.warning("GeoLite country DB unavailable: %s", exc)
    try:
        with maxminddb.open_database(settings.geolite_asn_db) as db:
            rec = db.get(ip) or {}
            if rec:
                info.asn = f"AS{rec.get('autonomous_system_number', '')} {rec.get('autonomous_system_organization', '')}".strip()
    except (FileNotFoundError, ValueError):
        pass
    return info


async def lookup(ip: str, settings: Settings, fetch: Callable[[str], Awaitable[str | None]]) -> GeoInfo:
    """`fetch(url)` performs an HTTP GET *through the exit* and returns the body (or None)."""
    if settings.geo_provider == "none":
        return GeoInfo()
    if settings.geo_provider == "geolite":
        return geolite_lookup(ip, settings)
    try:
        body = await fetch(settings.geo_api_url.format(ip=ip))
    except Exception as exc:  # geolocation is best effort
        log.info("geo lookup failed: %s", exc)
        return GeoInfo()
    return parse_geo_json(body or "")
