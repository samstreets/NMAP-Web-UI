"""Building nmap command lines, and reading nmap's port/service tables."""
from __future__ import annotations

import ipaddress
from functools import lru_cache
from pathlib import Path

from scanner_common.validators import ValidationError, expand_port_ranges, parse_port_list, validate_timing

NMAP_SERVICES = Path("/usr/share/nmap/nmap-services")
UDP_TOP_PORTS = 100


def _output_args(xml_path: str) -> list[str]:
    """XML to stdout (simple), or XML to a file plus verbose console output on stdout, which reports each
    open port as it is found ("Discovered open port ...") and progress with an ETA. The latter keeps
    partial results if the scan is stopped early."""
    if xml_path == "-":
        return ["--stats-every", "5s", "-oX", "-"]
    return ["-v", "--stats-every", "30s", "-oX", xml_path]


def tuning_args(min_rate: int, max_retries: int, max_rate: int = 0) -> list[str]:
    """Bound nmap's speed and retries for tunnels (see Settings.tunnel_nmap_max_rate for why)."""
    args: list[str] = []
    if max_rate > 0:
        args += ["--max-rate", str(int(max_rate))]
    if min_rate > 0:
        args += ["--min-rate", str(int(min(min_rate, max_rate) if max_rate > 0 else min_rate))]
    if max_retries >= 0:
        args += ["--max-retries", str(int(max_retries))]
    return args


def build_tcp_args(target: str, port_preset: str, custom_ports: str, timing: str, service_detection: bool,
                   *, xml_path: str = "-", tuning: list[str] | None = None) -> list[str]:
    """nmap argv for the TCP SYN scan. All inputs are re-validated here (defence in depth)."""
    ip = ipaddress.ip_address(target)  # raises on anything that is not a bare IP
    validate_timing(timing)
    args = ["nmap", "-n", "-Pn", "-sS", f"-{timing}", "--open", "--reason", *_output_args(xml_path), *(tuning or [])]
    if ip.version == 6:
        args.append("-6")
    if port_preset == "all":
        args.append("-p-")
    elif port_preset == "top1000":
        args += ["--top-ports", "1000"]
    elif port_preset == "custom":
        from scanner_common.validators import format_port_ranges

        args += ["-p", format_port_ranges(parse_port_list(custom_ports, max_items=100_000))]
    else:
        raise ValidationError("invalid port preset")
    if service_detection:
        args.append("-sV")
    args.append(str(ip))
    return args


def build_udp_args(target: str, timing: str, *, xml_path: str = "-", tuning: list[str] | None = None) -> list[str]:
    ip = ipaddress.ip_address(target)
    validate_timing(timing)
    args = ["nmap", "-n", "-Pn", "-sU", f"-{timing}", "--open", "--reason", *_output_args(xml_path), *(tuning or []),
            "--top-ports", str(UDP_TOP_PORTS)]
    if ip.version == 6:
        args.append("-6")
    args.append(str(ip))
    return args


@lru_cache
def _services() -> tuple[dict[int, str], list[int]]:
    names: dict[int, str] = {}
    freq: list[tuple[float, int]] = []
    try:
        for line in NMAP_SERVICES.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) < 3 or not parts[1].endswith("/tcp"):
                continue
            port = int(parts[1].split("/")[0])
            names.setdefault(port, parts[0])
            try:
                freq.append((float(parts[2]), port))
            except ValueError:
                pass
    except FileNotFoundError:
        pass
    freq.sort(reverse=True)
    return names, [p for _, p in freq]


def service_name(port: int) -> str:
    return _services()[0].get(port, "")


def proxy_port_list(port_preset: str, custom_ports: str) -> list[int]:
    if port_preset == "all":
        return list(range(1, 65536))
    if port_preset == "top1000":
        top = _services()[1][:1000]
        return sorted(top) if top else list(range(1, 1001))
    return expand_port_ranges(parse_port_list(custom_ports, max_items=100_000))
