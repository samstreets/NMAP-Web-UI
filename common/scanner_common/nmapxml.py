"""Parse nmap XML output (-oX) into plain data structures."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from defusedxml import ElementTree as ET

_PROGRESS_RE = re.compile(r'<taskprogress\b[^>]*\btask="([^"]*)"[^>]*\bpercent="([0-9.]+)"')


class NmapParseError(ValueError):
    pass


@dataclass
class PortInfo:
    proto: str
    port: int
    state: str
    reason: str = ""
    service: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""


@dataclass
class NmapResult:
    host_state: str = "unknown"
    host_reason: str = ""
    ports: list[PortInfo] = field(default_factory=list)
    extraports: list[dict] = field(default_factory=list)  # [{"state": "filtered", "count": 65530, "proto": "tcp"}]
    elapsed: float | None = None
    exit_status: str = ""
    errormsg: str = ""
    args: str = ""


def parse_progress(chunk: str) -> list[tuple[str, float]]:
    """Extract (task, percent) pairs from streamed XML text (taskprogress elements)."""
    return [(t, float(p)) for t, p in _PROGRESS_RE.findall(chunk)]


def parse_nmap_xml(xml_text: str | bytes) -> NmapResult:
    if not xml_text or not (xml_text.strip() if isinstance(xml_text, str) else xml_text.strip()):
        raise NmapParseError("nmap produced no XML output")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise NmapParseError(f"invalid nmap XML: {exc}") from None
    except Exception as exc:  # defusedxml forbids DTDs/entities etc.
        raise NmapParseError(f"rejected nmap XML: {type(exc).__name__}") from None
    if root.tag != "nmaprun":
        raise NmapParseError("not an nmap XML document")

    res = NmapResult(args=root.get("args", ""))
    hosts = root.findall("host")
    if len(hosts) > 1:
        raise NmapParseError("expected results for a single host")
    if hosts:
        host = hosts[0]
        st = host.find("status")
        if st is not None:
            res.host_state = st.get("state", "unknown")
            res.host_reason = st.get("reason", "")
        ports_el = host.find("ports")
        if ports_el is not None:
            for ep in ports_el.findall("extraports"):
                proto = ""
                for er in ep.findall("extrareasons"):
                    proto = er.get("proto", proto)
                try:
                    count = int(ep.get("count", "0"))
                except ValueError:
                    count = 0
                res.extraports.append({"state": ep.get("state", ""), "count": count, "proto": proto})
            for p in ports_el.findall("port"):
                state_el = p.find("state")
                svc = p.find("service")
                try:
                    portid = int(p.get("portid", ""))
                except ValueError:
                    continue
                if not 0 < portid < 65536:
                    continue
                res.ports.append(
                    PortInfo(
                        proto=p.get("protocol", "tcp"),
                        port=portid,
                        state=state_el.get("state", "unknown") if state_el is not None else "unknown",
                        reason=state_el.get("reason", "") if state_el is not None else "",
                        service=(svc.get("name", "") if svc is not None else "")[:64],
                        product=(svc.get("product", "") if svc is not None else "")[:128],
                        version=(svc.get("version", "") if svc is not None else "")[:128],
                        extrainfo=(svc.get("extrainfo", "") if svc is not None else "")[:255],
                    )
                )
    rs = root.find("runstats")
    if rs is not None:
        fin = rs.find("finished")
        if fin is not None:
            try:
                res.elapsed = float(fin.get("elapsed", ""))
            except ValueError:
                pass
            res.exit_status = fin.get("exit", "")
            res.errormsg = fin.get("errormsg", "")
    return res
