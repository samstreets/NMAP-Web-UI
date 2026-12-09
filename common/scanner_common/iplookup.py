"""IP address lookup: local classification plus parsers for geolocation and RDAP (whois) answers.

Pure functions only: the worker does the network requests (the web container never touches the
network on a user's behalf) and stores the normalised result built here as JSON.
"""
from __future__ import annotations

import ipaddress
import json
from typing import Any

# Special-purpose ranges worth naming (checked in order; the first match wins).
_NAMED_RANGES: list[tuple[str, str]] = [
    ("0.0.0.0/8", "\"this network\" (RFC 791)"),
    ("10.0.0.0/8", "private network (RFC 1918)"),
    ("100.64.0.0/10", "carrier-grade NAT shared space (RFC 6598)"),
    ("127.0.0.0/8", "loopback"),
    ("169.254.0.0/16", "link-local (RFC 3927)"),
    ("172.16.0.0/12", "private network (RFC 1918)"),
    ("192.0.0.0/24", "IETF protocol assignments (RFC 6890)"),
    ("192.0.2.0/24", "documentation range TEST-NET-1 (RFC 5737)"),
    ("192.88.99.0/24", "deprecated 6to4 relay anycast (RFC 7526)"),
    ("192.168.0.0/16", "private network (RFC 1918)"),
    ("198.18.0.0/15", "benchmarking (RFC 2544)"),
    ("198.51.100.0/24", "documentation range TEST-NET-2 (RFC 5737)"),
    ("203.0.113.0/24", "documentation range TEST-NET-3 (RFC 5737)"),
    ("224.0.0.0/4", "multicast"),
    ("240.0.0.0/4", "reserved (RFC 1112)"),
    ("255.255.255.255/32", "limited broadcast"),
    ("::/128", "unspecified address"),
    ("::1/128", "loopback"),
    ("::ffff:0:0/96", "IPv4-mapped address"),
    ("64:ff9b::/96", "NAT64 well-known prefix (RFC 6052)"),
    ("100::/64", "discard-only (RFC 6666)"),
    ("2001:db8::/32", "documentation range (RFC 3849)"),
    ("fc00::/7", "unique local address (RFC 4193)"),
    ("fe80::/10", "link-local"),
    ("ff00::/8", "multicast"),
]
_NETS = [(ipaddress.ip_network(n), label) for n, label in _NAMED_RANGES]


class LookupInputError(ValueError):
    pass


def normalise_ip(value: str) -> str:
    """Return the canonical text form of an IPv4/IPv6 address, or raise LookupInputError."""
    v = (value or "").strip()
    if v.startswith("[") and v.endswith("]"):
        v = v[1:-1]
    if not v or len(v) > 45:
        raise LookupInputError("Enter an IPv4 or IPv6 address.")
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        raise LookupInputError("That is not a valid IPv4 or IPv6 address (host names are not accepted).") from None
    return str(ip)


def classify(ip_text: str) -> dict[str, Any]:
    """Facts about an address that need no network access."""
    ip = ipaddress.ip_address(ip_text)
    label = ""
    for net, name in _NETS:
        if ip.version == net.version and ip in net:
            label = name
            break
    info: dict[str, Any] = {
        "version": ip.version,
        "is_global": bool(ip.is_global) and not ip.is_multicast,
        "special": label,
        "reverse_pointer": ip.reverse_pointer,
    }
    if ip.version == 6:
        if ip.ipv4_mapped:
            info["embedded_ipv4"] = str(ip.ipv4_mapped)
        elif ip.sixtofour:
            info["embedded_ipv4"] = str(ip.sixtofour)
        elif ip.teredo:
            info["embedded_ipv4"] = str(ip.teredo[1])
    return info


def flag_emoji(code: str) -> str:
    code = (code or "").strip().upper()
    if len(code) != 2 or not code.isalpha():
        return ""
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in code)


def _s(v: Any, limit: int = 200) -> str:
    if v is None or isinstance(v, (dict, list)):
        return ""
    return str(v).strip()[:limit]


def _num(v: Any) -> float | None:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if f == f else None  # drop NaN


def _asn_text(v: Any) -> str:
    """'AS15169', 15169 or 'AS15169 Google LLC' -> 'AS15169'."""
    s = _s(v)
    if not s:
        return ""
    first = s.split()[0]
    if first.upper().startswith("AS"):
        first = first[2:]
    return f"AS{first}" if first.isdigit() else ""


def parse_geo(body: str) -> dict[str, Any]:
    """Normalise a geolocation API answer. Accepts ipwho.is, ip-api.com, ipapi.co and ipinfo.io shapes.

    Raises LookupInputError with the provider's message when the answer reports a failure.
    """
    try:
        d = json.loads(body)
    except ValueError:
        raise LookupInputError("the geolocation service returned something that is not JSON") from None
    if not isinstance(d, dict):
        raise LookupInputError("unexpected answer from the geolocation service")
    if d.get("success") is False or d.get("status") == "fail" or d.get("error") is True:
        msg = _s(d.get("message") or d.get("reason") or "lookup failed", 200)
        raise LookupInputError(f"the geolocation service said: {msg}")
    if isinstance(d.get("error"), dict):  # ipinfo.io
        msg = _s(d["error"].get("message") or d["error"].get("title"), 200)
        raise LookupInputError(f"the geolocation service said: {msg or 'lookup failed'}")

    conn = d.get("connection") if isinstance(d.get("connection"), dict) else {}
    tz = d.get("timezone")
    tz_id, tz_utc = "", ""
    if isinstance(tz, dict):  # ipwho.is
        tz_id, tz_utc = _s(tz.get("id")), _s(tz.get("utc"))
    else:
        tz_id = _s(tz)
        tz_utc = _s(d.get("utc_offset"))
        if len(tz_utc) == 5 and tz_utc[0] in "+-":  # ipapi.co: "-0700"
            tz_utc = f"{tz_utc[:3]}:{tz_utc[3:]}"

    country = _s(d.get("country_name") or d.get("country"))
    code = _s(d.get("country_code") or d.get("countryCode"))
    if len(country) == 2 and not code:  # ipinfo.io puts the code in "country"
        code, country = country, ""

    lat, lon = _num(d.get("latitude", d.get("lat"))), _num(d.get("longitude", d.get("lon")))
    if (lat is None or lon is None) and isinstance(d.get("loc"), str) and "," in d["loc"]:  # ipinfo.io
        a, _, b = d["loc"].partition(",")
        lat, lon = _num(a), _num(b)

    as_field = d.get("as") or d.get("asn") or conn.get("asn") or d.get("org") or ""
    asn = _asn_text(as_field)
    org = _s(conn.get("org") or d.get("org") or d.get("asname"))
    if org.upper().startswith("AS") and org.split()[0][2:].isdigit():  # ipinfo.io: "AS15169 Google LLC"
        org = org.partition(" ")[2]
    isp = _s(conn.get("isp") or d.get("isp"))
    as_name = _s(d.get("asname"))
    if not as_name and isinstance(d.get("as"), str) and " " in d["as"]:  # ip-api.com: "AS15169 Google LLC"
        as_name = d["as"].partition(" ")[2].strip()

    flags = {}
    for key in ("proxy", "hosting", "mobile"):  # ip-api.com
        if isinstance(d.get(key), bool):
            flags[key] = d[key]
    sec = d.get("security") if isinstance(d.get("security"), dict) else {}
    for key in ("proxy", "vpn", "tor", "hosting", "anonymous"):
        if isinstance(sec.get(key), bool):
            flags[key] = sec[key]
    if isinstance(d.get("privacy"), dict):  # ipinfo.io paid plans
        for key in ("vpn", "proxy", "tor", "relay", "hosting"):
            if isinstance(d["privacy"].get(key), bool):
                flags[key] = d["privacy"][key]

    out = {
        "continent": _s(d.get("continent")),
        "country": country,
        "country_code": code.upper()[:2],
        "region": _s(d.get("region") or d.get("regionName")),
        "city": _s(d.get("city")),
        "postal": _s(d.get("postal") or d.get("zip")),
        "latitude": lat,
        "longitude": lon,
        "timezone": tz_id,
        "utc_offset": tz_utc,
        "asn": asn,
        "as_name": as_name,
        "org": org,
        "isp": isp,
        "domain": _s(conn.get("domain")),
        "network": _s(d.get("network")),
        "reverse": _s(d.get("reverse") or d.get("hostname")),
        "flags": flags,
    }
    return {k: v for k, v in out.items() if v not in ("", None, {})}


# --------------------------------------------------------------------------- RDAP


def _vcard(entity: dict) -> dict[str, str]:
    out: dict[str, str] = {}
    arr = entity.get("vcardArray")
    if not (isinstance(arr, list) and len(arr) == 2 and isinstance(arr[1], list)):
        return out
    for prop in arr[1]:
        if not (isinstance(prop, list) and len(prop) >= 4):
            continue
        name, params, _typ, value = prop[0], prop[1], prop[2], prop[3]
        if name == "fn" and "name" not in out:
            out["name"] = _s(value)
        elif name == "org" and "org" not in out:
            out["org"] = _s(value if not isinstance(value, list) else " ".join(map(str, value)))
        elif name == "email" and "email" not in out:
            out["email"] = _s(value)
        elif name == "tel" and "phone" not in out:
            out["phone"] = _s(value).removeprefix("tel:")
        elif name == "adr" and "address" not in out:
            label = params.get("label") if isinstance(params, dict) else None
            if label:
                out["address"] = _s(label, 300).replace("\n", ", ")
            elif isinstance(value, list):
                out["address"] = ", ".join(_s(p) for p in value if _s(p))[:300]
    return {k: v for k, v in out.items() if v}


def _walk_entities(entities: Any, depth: int = 0):
    if not isinstance(entities, list) or depth > 3:
        return
    for e in entities:
        if isinstance(e, dict):
            yield e
            yield from _walk_entities(e.get("entities"), depth + 1)


def parse_rdap(body: str) -> dict[str, Any]:
    """Normalise an RDAP 'ip network' object (RFC 9083) into the fields worth showing."""
    try:
        d = json.loads(body)
    except ValueError:
        raise LookupInputError("the RDAP service returned something that is not JSON") from None
    if not isinstance(d, dict) or d.get("objectClassName") not in (None, "ip network"):
        raise LookupInputError("unexpected answer from the RDAP service")
    if "errorCode" in d:
        raise LookupInputError(f"RDAP error {d.get('errorCode')}: {_s(d.get('title') or d.get('description'))}")

    cidrs = []
    for c in d.get("cidr0_cidrs") or []:
        if isinstance(c, dict) and c.get("length") is not None:
            prefix = c.get("v4prefix") or c.get("v6prefix")
            if prefix:
                cidrs.append(f"{prefix}/{c['length']}")
    start, end = _s(d.get("startAddress")), _s(d.get("endAddress"))
    if not cidrs and start and end:
        try:
            cidrs = [str(n) for n in ipaddress.summarize_address_range(ipaddress.ip_address(start), ipaddress.ip_address(end))][:8]
        except (ValueError, TypeError):
            pass

    events = {}
    for ev in d.get("events") or []:
        if isinstance(ev, dict) and ev.get("eventAction") in ("registration", "last changed"):
            events[ev["eventAction"].replace(" ", "_")] = _s(ev.get("eventDate"))[:10]

    contacts: dict[str, dict[str, str]] = {}
    for ent in _walk_entities(d.get("entities")):
        roles = [r for r in (ent.get("roles") or []) if isinstance(r, str)]
        card = _vcard(ent)
        if ent.get("handle"):
            card["handle"] = _s(ent["handle"], 64)
        for role in roles:
            if role in ("registrant", "abuse", "technical", "administrative", "noc") and role not in contacts and card:
                contacts[role] = card

    remarks = []
    for r in d.get("remarks") or []:
        if isinstance(r, dict) and isinstance(r.get("description"), list):
            text = " ".join(_s(x, 500) for x in r["description"] if _s(x))
            if text:
                remarks.append(text[:500])

    out = {
        "handle": _s(d.get("handle"), 64),
        "name": _s(d.get("name"), 128),
        "type": _s(d.get("type"), 64),
        "country": _s(d.get("country"), 8),
        "range": f"{start} – {end}" if start and end else "",
        "cidrs": cidrs,
        "parent_handle": _s(d.get("parentHandle"), 64),
        "port43": _s(d.get("port43"), 64),
        "registered": events.get("registration", ""),
        "last_changed": events.get("last_changed", ""),
        "contacts": contacts,
        "remarks": remarks[:5],
    }
    return {k: v for k, v in out.items() if v not in ("", [], {}, None)}


def registry_name(port43: str) -> str:
    p = (port43 or "").lower()
    for key, name in (("arin", "ARIN"), ("ripe", "RIPE NCC"), ("apnic", "APNIC"), ("lacnic", "LACNIC"), ("afrinic", "AFRINIC")):
        if key in p:
            return name
    return ""
