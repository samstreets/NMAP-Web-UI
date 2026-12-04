"""Tiny blocking HTTP(S) GET client with pluggable DNS and proxy support.

Used for the public-IP check and geolocation lookups, both *inside* a job's network
namespace (with an explicit DNS server, because the namespace has no resolv.conf of its
own) and through SOCKS5/HTTP proxies (with remote DNS).
"""
from __future__ import annotations

import base64
import ipaddress
import os
import random
import socket
import ssl
import struct
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_BODY = 64 * 1024
USER_AGENT = "multi-exit-scanner/1.0"


class HttpError(Exception):
    pass


# --------------------------------------------------------------------------- DNS


def _dns_query(name: str, qtype: int, server: str, timeout: float) -> list[str]:
    tid = random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)  # RD
    qname = b"".join(bytes([len(p)]) + p.encode("idna") for p in name.rstrip(".").split(".")) + b"\x00"
    packet = header + qname + struct.pack("!HH", qtype, 1)
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(packet, (server, 53))
        while True:
            data, _ = s.recvfrom(4096)
            if len(data) >= 12 and struct.unpack("!H", data[:2])[0] == tid:
                break
    _, flags, qd, an, _, _ = struct.unpack("!HHHHHH", data[:12])
    if flags & 0x000F:
        raise HttpError(f"DNS error rcode={flags & 0xF} for {name}")
    off = 12

    def skip_name(off: int) -> int:
        while True:
            ln = data[off]
            if ln == 0:
                return off + 1
            if ln & 0xC0 == 0xC0:
                return off + 2
            off += ln + 1

    for _ in range(qd):
        off = skip_name(off) + 4
    out = []
    for _ in range(an):
        off = skip_name(off)
        rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        off += rdlen
        if rtype == 1 and rdlen == 4:
            out.append(socket.inet_ntop(socket.AF_INET, rdata))
        elif rtype == 28 and rdlen == 16:
            out.append(socket.inet_ntop(socket.AF_INET6, rdata))
    return out


def resolve(host: str, dns_server: str | None, timeout: float = 5.0) -> list[str]:
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    if dns_server is None:  # system resolver (root namespace only)
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        return list(dict.fromkeys(i[4][0] for i in infos))
    addrs = _dns_query(host, 1, dns_server, timeout)
    if not addrs:
        addrs = _dns_query(host, 28, dns_server, timeout)
    if not addrs:
        raise HttpError(f"could not resolve {host} via {dns_server}")
    return addrs


# --------------------------------------------------------------------------- proxies


@dataclass
class Proxy:
    scheme: str  # socks5 | http
    host: str
    port: int
    username: str | None = None
    password: str | None = None


SOCKS5_REPLIES = {
    0: "succeeded", 1: "general failure", 2: "not allowed by ruleset", 3: "network unreachable",
    4: "host unreachable", 5: "connection refused", 6: "TTL expired", 7: "command not supported", 8: "address type not supported",
}


class ProxyConnectError(Exception):
    def __init__(self, message: str, code: int | None = None):
        super().__init__(message)
        self.code = code


def _recv_exact(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ProxyConnectError("proxy closed the connection")
        buf += chunk
    return buf


def socks5_handshake(s: socket.socket, proxy: Proxy, host: str, port: int) -> None:
    methods = b"\x00\x02" if proxy.username else b"\x00"
    s.sendall(b"\x05" + bytes([len(methods)]) + methods)
    ver, method = _recv_exact(s, 2)
    if ver != 5:
        raise ProxyConnectError("not a SOCKS5 proxy")
    if method == 2:
        u = (proxy.username or "").encode()
        p = (proxy.password or "").encode()
        s.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
        if _recv_exact(s, 2)[1] != 0:
            raise ProxyConnectError("SOCKS5 authentication failed")
    elif method != 0:
        raise ProxyConnectError("SOCKS5 proxy requires an unsupported auth method")
    try:
        ip = ipaddress.ip_address(host)
        addr = (b"\x01" + ip.packed) if ip.version == 4 else (b"\x04" + ip.packed)
    except ValueError:
        h = host.encode("idna")
        addr = b"\x03" + bytes([len(h)]) + h
    s.sendall(b"\x05\x01\x00" + addr + struct.pack("!H", port))
    ver, rep, _, atyp = _recv_exact(s, 4)
    if rep != 0:
        raise ProxyConnectError(f"SOCKS5: {SOCKS5_REPLIES.get(rep, 'error %d' % rep)}", rep)
    if atyp == 1:
        _recv_exact(s, 4 + 2)
    elif atyp == 4:
        _recv_exact(s, 16 + 2)
    elif atyp == 3:
        _recv_exact(s, _recv_exact(s, 1)[0] + 2)


def http_connect_handshake(s: socket.socket, proxy: Proxy, host: str, port: int) -> None:
    target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    req = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nUser-Agent: {USER_AGENT}\r\n"
    if proxy.username:
        cred = base64.b64encode(f"{proxy.username}:{proxy.password or ''}".encode()).decode()
        req += f"Proxy-Authorization: Basic {cred}\r\n"
    s.sendall((req + "\r\n").encode())
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = s.recv(4096)
        if not chunk:
            raise ProxyConnectError("proxy closed the connection")
        data += chunk
        if len(data) > 16384:
            raise ProxyConnectError("oversized proxy response")
    status_line = data.split(b"\r\n", 1)[0].decode("latin-1")
    parts = status_line.split(" ", 2)
    code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    if code != 200:
        raise ProxyConnectError(f"HTTP proxy: {status_line[:80]}", code)


def open_connection(host: str, port: int, *, dns_server: str | None = None, proxy: Proxy | None = None, timeout: float = 10.0) -> socket.socket:
    if proxy is not None:
        s = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
        try:
            s.settimeout(timeout)
            if proxy.scheme == "socks5":
                socks5_handshake(s, proxy, host, port)
            else:
                http_connect_handshake(s, proxy, host, port)
        except Exception:
            s.close()
            raise
        return s
    last: Exception | None = None
    for addr in resolve(host, dns_server, timeout):
        try:
            return socket.create_connection((addr, port), timeout=timeout)
        except OSError as exc:
            last = exc
    raise HttpError(f"could not connect to {host}:{port}: {last}")


# --------------------------------------------------------------------------- GET


def http_get(url: str, *, dns_server: str | None = None, proxy: Proxy | None = None, timeout: float = 10.0) -> tuple[int, bytes]:
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise HttpError("only http(s) URLs are supported")
    port = u.port or (443 if u.scheme == "https" else 80)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    s = open_connection(u.hostname, port, dns_server=dns_server, proxy=proxy, timeout=timeout)
    try:
        if u.scheme == "https":
            ctx = ssl.create_default_context()
            cafile = os.environ.get("SSL_CERT_FILE")
            if cafile:
                ctx.load_verify_locations(cafile)
            s = ctx.wrap_socket(s, server_hostname=u.hostname)
        host_hdr = u.hostname if u.port is None else f"{u.hostname}:{u.port}"
        s.sendall(f"GET {path} HTTP/1.0\r\nHost: {host_hdr}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while len(data) <= MAX_BODY + 16384:
            chunk = s.recv(16384)
            if not chunk:
                break
            data += chunk
    finally:
        s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0].decode("latin-1")
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[1].isdigit():
        raise HttpError("malformed HTTP response")
    return int(parts[1]), body[:MAX_BODY]


def fetch_public_ip(url: str, **kw) -> str:
    status, body = http_get(url, **kw)
    if status != 200:
        raise HttpError(f"IP echo service returned HTTP {status}")
    text = body.decode("ascii", "replace").strip()
    if text.startswith("{"):
        import json

        d = json.loads(text)
        text = str(d.get("ip") or d.get("query") or "")
    return str(ipaddress.ip_address(text))


def fetch_public_ip_any(urls: list[str], **kw) -> str:
    """fetch_public_ip over several echo services, in order; raises the last error if none works."""
    last: Exception = HttpError("no IP echo URL configured")
    for url in urls:
        try:
            return fetch_public_ip(url, **kw)
        except Exception as exc:  # try the next service
            last = exc
    raise last
