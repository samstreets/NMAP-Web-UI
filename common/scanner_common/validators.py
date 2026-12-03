"""Validation of scan targets and port specifications."""
from __future__ import annotations

import ipaddress
import re

PORT_PRESETS = ("all", "top1000", "custom")
TIMING_PRESETS = {
    "T2": "Polite (slow, gentle)",
    "T3": "Normal",
    "T4": "Aggressive (default)",
    "T5": "Insane (fast, may miss ports)",
}

_TARGET_CHARS = re.compile(r"^[0-9A-Fa-f:.]+$")
_PORT_ITEM = re.compile(r"^(\d{1,5})(?:-(\d{1,5}))?$")


class ValidationError(ValueError):
    pass


def validate_target(raw: str, allow_private: bool = False) -> str:
    """Validate a single IPv4/IPv6 literal and return its canonical text form.

    Rejects CIDR, ranges, hostnames, zone ids, whitespace inside the value, and (unless
    allow_private) any address that is not globally routable.
    """
    if raw is None:
        raise ValidationError("Target is required.")
    value = raw.strip()
    if not value:
        raise ValidationError("Target is required.")
    if len(value) > 45 or not _TARGET_CHARS.match(value):
        # catches '/', '-', ',', '%', spaces, letters beyond hex, brackets, etc.
        raise ValidationError("Target must be a single IPv4 or IPv6 address (no CIDR, ranges or hostnames).")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise ValidationError("Target must be a single IPv4 or IPv6 address (no CIDR, ranges or hostnames).") from None

    if isinstance(ip, ipaddress.IPv4Address) and value.count(".") != 3:
        raise ValidationError("Target must be a dotted-quad IPv4 address.")

    check = ip
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            check = ip.ipv4_mapped
        elif ip.sixtofour is not None or ip.teredo is not None:
            raise ValidationError("6to4/Teredo addresses are not accepted; use the native address.")

    if check.is_unspecified or check.is_multicast:
        raise ValidationError("Unspecified and multicast addresses cannot be scanned.")
    if not allow_private:
        if check.is_loopback:
            raise ValidationError("Loopback addresses are blocked (set ALLOW_PRIVATE=true to allow).")
        if check.is_link_local:
            raise ValidationError("Link-local addresses are blocked (set ALLOW_PRIVATE=true to allow).")
        if check.is_private or check.is_reserved or not check.is_global:
            raise ValidationError("Private/reserved addresses are blocked (set ALLOW_PRIVATE=true to allow).")
        # Carrier-grade NAT (100.64/10) is not is_private but is not global either; covered above.
    return ip.compressed


def parse_port_list(raw: str, max_items: int = 200) -> list[tuple[int, int]]:
    """Parse '22,80,443,8000-8100' into sorted, merged ranges. Raises ValidationError."""
    if raw is None or not raw.strip():
        raise ValidationError("Enter at least one port.")
    items = [i.strip() for i in raw.replace(" ", "").split(",") if i.strip()]
    if not items:
        raise ValidationError("Enter at least one port.")
    if len(items) > max_items:
        raise ValidationError(f"At most {max_items} port items are allowed.")
    ranges: list[tuple[int, int]] = []
    for item in items:
        m = _PORT_ITEM.match(item)
        if not m:
            raise ValidationError(f"Invalid port item: {item[:20]!r}")
        lo = int(m.group(1))
        hi = int(m.group(2)) if m.group(2) else lo
        if not (1 <= lo <= 65535 and 1 <= hi <= 65535) or hi < lo:
            raise ValidationError(f"Invalid port range: {item[:20]!r}")
        ranges.append((lo, hi))
    ranges.sort()
    merged: list[tuple[int, int]] = []
    for lo, hi in ranges:
        if merged and lo <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return merged


def format_port_ranges(ranges: list[tuple[int, int]]) -> str:
    return ",".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in ranges)


def expand_port_ranges(ranges: list[tuple[int, int]]) -> list[int]:
    out: list[int] = []
    for lo, hi in ranges:
        out.extend(range(lo, hi + 1))
    return out


def validate_timing(value: str) -> str:
    if value not in TIMING_PRESETS:
        raise ValidationError("Invalid timing preset.")
    return value
