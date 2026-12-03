"""TCP connect scan through a SOCKS5 or HTTP CONNECT proxy.

nmap's --proxies option only applies to NSE and version detection, NOT to the port
scanning phase, so ``nmap -sT --proxies ...`` would send the scan straight from the
host. The worker therefore implements the connect scan itself: every probe is a
CONNECT request *to the proxy*, so by construction no packet goes to the target
from the host. The only outbound connections this module ever makes are to the proxy.

State mapping (inherently less reliable than a raw scan, since proxies report errors
in different ways):
  SOCKS5 reply 0 / HTTP 200            -> open
  SOCKS5 5 (refused) / HTTP 502/503    -> closed
  timeouts, unreachable, other errors  -> filtered
"""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import struct
from dataclasses import dataclass
from typing import Awaitable, Callable

from scanner_common.nmapxml import PortInfo

from .httpmini import Proxy

TIMING = {  # concurrency, per-connection timeout (s)
    "T2": (20, 10.0),
    "T3": (50, 6.0),
    "T4": (100, 4.0),
    "T5": (200, 2.5),
}


@dataclass
class ProbeResult:
    state: str
    reason: str


async def _read_exact(reader: asyncio.StreamReader, n: int) -> bytes:
    return await reader.readexactly(n)


async def probe(proxy: Proxy, target: str, port: int, timeout: float) -> ProbeResult:
    try:
        return await asyncio.wait_for(_probe(proxy, target, port), timeout)
    except asyncio.TimeoutError:
        return ProbeResult("filtered", "timeout")
    except (ConnectionError, OSError, asyncio.IncompleteReadError) as exc:
        return ProbeResult("filtered", f"proxy-error:{type(exc).__name__}")


async def _probe(proxy: Proxy, target: str, port: int) -> ProbeResult:
    reader, writer = await asyncio.open_connection(proxy.host, proxy.port)
    try:
        if proxy.scheme == "socks5":
            methods = b"\x00\x02" if proxy.username else b"\x00"
            writer.write(b"\x05" + bytes([len(methods)]) + methods)
            await writer.drain()
            ver, method = await _read_exact(reader, 2)
            if ver != 5:
                return ProbeResult("filtered", "proxy-error:not-socks5")
            if method == 2:
                u = (proxy.username or "").encode()
                p = (proxy.password or "").encode()
                writer.write(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
                await writer.drain()
                if (await _read_exact(reader, 2))[1] != 0:
                    raise ProxyAuthError("SOCKS5 authentication failed")
            elif method != 0:
                raise ProxyAuthError("SOCKS5 proxy requires an unsupported authentication method")
            ip = ipaddress.ip_address(target)
            addr = (b"\x01" + ip.packed) if ip.version == 4 else (b"\x04" + ip.packed)
            writer.write(b"\x05\x01\x00" + addr + struct.pack("!H", port))
            await writer.drain()
            _, rep = await _read_exact(reader, 2)
            if rep == 0:
                return ProbeResult("open", "socks-success")
            if rep == 5:
                return ProbeResult("closed", "socks-refused")
            if rep == 2:
                raise ProxyAuthError("SOCKS5 proxy refused the connection by policy")
            return ProbeResult("filtered", f"socks-reply-{rep}")
        else:
            host = f"[{target}]" if ":" in target else target
            req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
            if proxy.username:
                cred = base64.b64encode(f"{proxy.username}:{proxy.password or ''}".encode()).decode()
                req += f"Proxy-Authorization: Basic {cred}\r\n"
            writer.write((req + "\r\n").encode())
            await writer.drain()
            line = (await reader.readline()).decode("latin-1")
            parts = line.split(" ", 2)
            code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
            if code == 200:
                return ProbeResult("open", "http-200")
            if code == 407:
                raise ProxyAuthError("HTTP proxy authentication failed (407)")
            if code in (502, 503):
                return ProbeResult("closed", f"http-{code}")
            return ProbeResult("filtered", f"http-{code or 'error'}")
    finally:
        writer.close()


class ProxyAuthError(Exception):
    pass


async def scan_ports(
    proxy: Proxy,
    target: str,
    ports: list[int],
    timing: str,
    max_concurrency: int,
    on_progress: Callable[[float], Awaitable[None]] | None = None,
) -> tuple[list[PortInfo], dict[str, int]]:
    concurrency, timeout = TIMING.get(timing, TIMING["T4"])
    concurrency = max(1, min(concurrency, max_concurrency))
    sem = asyncio.Semaphore(concurrency)
    results: dict[int, ProbeResult] = {}
    done = 0
    total = len(ports)
    auth_error: list[str] = []

    async def worker(port: int) -> None:
        nonlocal done
        async with sem:
            if auth_error:
                return
            try:
                results[port] = await probe(proxy, target, port, timeout)
            except ProxyAuthError as exc:
                auth_error.append(str(exc))
            done += 1

    async def reporter() -> None:
        while True:
            await asyncio.sleep(3)
            if on_progress:
                await on_progress(100.0 * done / max(total, 1))

    rep = asyncio.create_task(reporter())
    try:
        await asyncio.gather(*(worker(p) for p in ports))
    finally:
        rep.cancel()
    if auth_error:
        raise ProxyAuthError(auth_error[0])
    open_ports = [PortInfo(proto="tcp", port=p, state="open", reason=r.reason) for p, r in sorted(results.items()) if r.state == "open"]
    counts: dict[str, int] = {}
    for r in results.values():
        if r.state != "open":
            counts[r.state] = counts.get(r.state, 0) + 1
    return open_ports, counts
