"""Helper executed *inside* a job namespace via nsenter.

    python3 -m scanworker.nshelper ipcheck --url URL --dns 1.1.1.1
    python3 -m scanworker.nshelper fetch --url URL --dns 1.1.1.1

Prints one line of JSON. Never prints secrets (it receives none).
"""
from __future__ import annotations

import argparse
import json
import sys

from scanworker.httpmini import fetch_public_ip, http_get


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("cmd", choices=["ipcheck", "fetch"])
    p.add_argument("--url", required=True)
    p.add_argument("--dns", default=None, help="DNS server IP; omit to use the system resolver")
    p.add_argument("--timeout", type=float, default=10.0)
    a = p.parse_args(argv)
    try:
        if a.cmd == "ipcheck":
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
