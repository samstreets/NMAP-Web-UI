"""Helper executed *inside* a job namespace via nsenter.

    python3 -m scanworker.nshelper ipcheck --url URL --dns 1.1.1.1
    python3 -m scanworker.nshelper fetch --url URL --dns 1.1.1.1
    python3 -m scanworker.nshelper diag --dns 10.2.0.1      (where does the tunnel break?)

Prints one line of JSON. Never prints secrets (it receives none).
"""
from __future__ import annotations

import argparse
import json
import sys

import socket
import time

from scanworker.httpmini import fetch_public_ip, http_get, resolve

DIAG_HOST = "1.1.1.1"
ALIVE_HOSTS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")  # Cloudflare: answers HTTP and HTTPS by IP, no DNS needed


def _step(fn) -> str:
    t = time.monotonic()
    try:
        extra = fn()
        return f"ok{(' ' + extra) if extra else ''} ({(time.monotonic() - t) * 1000:.0f} ms)"
    except Exception as exc:
        return f"failed ({type(exc).__name__})"


def diag(dns: str | None, timeout: float) -> dict:
    """Small, independent probes through the tunnel, from cheapest to largest packets."""
    def tcp():
        socket.create_connection((DIAG_HOST, 443), timeout=timeout).close()

    def http_small():
        status, body = http_get(f"http://{DIAG_HOST}/cdn-cgi/trace", timeout=timeout)
        ip = next((l[3:] for l in body.decode("ascii", "replace").splitlines() if l.startswith("ip=")), "")
        return f"exit {ip}" if ip else f"HTTP {status}"

    def https():
        http_get(f"https://{DIAG_HOST}/cdn-cgi/trace", timeout=timeout)

    return {
        "dns": _step(lambda: resolve("api.ipify.org", dns, timeout=timeout) and None) if dns else "skipped",
        "tcp": _step(tcp),
        "http": _step(http_small),
        "https": _step(https),
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("cmd", choices=["ipcheck", "fetch", "diag", "alive"])
    p.add_argument("--url", default="")
    p.add_argument("--dns", default=None, help="DNS server IP; omit to use the system resolver")
    p.add_argument("--timeout", type=float, default=10.0)
    a = p.parse_args(argv)
    try:
        if a.cmd == "alive":  # cheap: does any TCP connection still get through the tunnel?
            for host in ALIVE_HOSTS:
                try:
                    socket.create_connection((host, 443), timeout=a.timeout).close()
                    print(json.dumps({"ok": True}))
                    return 0
                except OSError:
                    continue
            print(json.dumps({"ok": False, "error": "no TCP connection through the tunnel"}))
            return 1
        if a.cmd == "diag":
            print(json.dumps({"ok": True, "diag": diag(a.dns, min(a.timeout, 6.0))}))
        elif a.cmd == "ipcheck":
            print(json.dumps({"ok": True, "ip": fetch_public_ip(a.url, dns_server=a.dns, timeout=a.timeout)}))
        else:
            status, body = http_get(a.url, dns_server=a.dns, timeout=a.timeout)
            print(json.dumps({"ok": True, "status": status, "body": body.decode("utf-8", "replace")}))
        return 0
    except Exception as exc:  # report, never raise a traceback
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300]}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
