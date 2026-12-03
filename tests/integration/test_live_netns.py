"""Live test of the real namespace machinery (no VPN provider needed).

A veth pair stands in for the VPN tunnel: one end is moved into the job namespace exactly
like a WireGuard/OpenVPN interface would be. Exercises unshare/nsenter, the in-namespace
IP check, fail-closed verification, a real nmap SYN scan inside the namespace, and
teardown.

Needs root + CAP_NET_ADMIN + nmap/iproute2/util-linux. Run with:
    MES_LIVE_TESTS=1 pytest tests/integration
(or `make test-live`, which runs it inside the worker container).
"""
from __future__ import annotations

import asyncio
import os
import shutil
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(
    os.environ.get("MES_LIVE_TESTS") != "1" or os.geteuid() != 0 or not all(shutil.which(b) for b in ("nmap", "unshare", "nsenter", "ip")),
    reason="live namespace tests disabled (set MES_LIVE_TESTS=1, run as root with nmap/iproute2)",
)

from conftest import make_user  # noqa: E402
from test_worker import job_row, make_job  # noqa: E402

from scanner_common.config import Settings  # noqa: E402
from scanner_common.models import PortResult  # noqa: E402
from scanworker.cmd import CommandRunner  # noqa: E402
from scanworker.netns import HOLDER_MARKER  # noqa: E402
from scanworker.runner import HostIPCache, JobRunner  # noqa: E402
from scanworker.store import Store  # noqa: E402
from scanworker.tunnels import TunnelInfo  # noqa: E402

HOST_SIDE = "10.99.0.1"
NS_SIDE = "10.99.0.2"
FAKE_EXIT_IP = "198.51.100.77"
REAL_HOST_IP = "203.0.113.200"


class VethTunnel:
    """Stand-in for a VPN: a veth pair with one end in the job namespace."""

    def __init__(self, runner, ns, job_id, routed=True):
        self.runner, self.ns, self.routed = runner, ns, routed
        self.host, self.peer = f"vh{job_id}", f"vn{job_id}"

    async def up(self):
        r, pid = self.runner, self.ns.pid
        await r.run(["ip", "link", "add", self.host, "type", "veth", "peer", "name", self.peer])
        await r.run(["ip", "addr", "add", f"{HOST_SIDE}/30", "dev", self.host])
        await r.run(["ip", "link", "set", self.host, "up"])
        await r.run(["ip", "link", "set", self.peer, "netns", str(pid)])
        if self.routed:
            await r.run(["ip", "addr", "add", f"{NS_SIDE}/30", "dev", self.peer], ns_pid=pid)
            await r.run(["ip", "link", "set", self.peer, "up"], ns_pid=pid)
            await r.run(["ip", "route", "add", "default", "via", HOST_SIDE], ns_pid=pid)
        return TunnelInfo(iface=self.peer, dns=[], ipv4=True)

    async def down(self):
        await self.runner.run(["ip", "link", "del", self.host], check=False)


@pytest.fixture()
def echo_server():
    class H(BaseHTTPRequestHandler):
        reply = FAKE_EXIT_IP

        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(H.reply.encode())

        def log_message(self, *a):
            pass

    started = []

    def start():
        srv = HTTPServer((HOST_SIDE, 8099), H)
        extra = socket.socket()
        extra.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        extra.bind((HOST_SIDE, 8443))
        extra.listen()
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        started.append((srv, extra))

    yield H, start
    for srv, extra in started:
        srv.shutdown()
        srv.server_close()
        extra.close()


@pytest.fixture()
def live(app, tmp_path, monkeypatch):
    from app import database

    os.environ["PYTHONPATH"] = os.pathsep.join([str(ROOT / "common"), str(ROOT / "worker")])
    settings = Settings(app_encryption_key=os.environ["APP_ENCRYPTION_KEY"], workdir=str(tmp_path / "work"), geo_provider="none", allow_private=True,
                        ip_echo_url=f"http://{HOST_SIDE}:8099/", tunnel_up_timeout_s=20)

    async def host_ip():
        return REAL_HOST_IP

    store = Store(database.session_factory(), "live")
    return settings, store, HostIPCache(settings, fetch=host_ip)


def leftover_holders():
    out = []
    for pid in os.listdir("/proc"):
        if pid.isdigit():
            try:
                if HOLDER_MARKER.encode() in Path(f"/proc/{pid}/cmdline").read_bytes():
                    out.append(pid)
            except OSError:
                pass
    return out


def run_job(settings, store, host, job_id, routed=True, on_up=None):
    jr = JobRunner(settings, store, CommandRunner(), host)
    orig = jr._make_tunnel

    def make(ctx, ns):
        orig(ctx, ns)  # still validates the stored config
        t = VethTunnel(jr.cmd, ns, ctx.job["id"], routed)
        if on_up:
            real_up = t.up

            async def up():
                info = await real_up()
                on_up()
                return info

            t.up = up
        return t

    jr._make_tunnel = make
    asyncio.run(jr.run(job_id))


def test_live_scan_through_namespace(db, live, echo_server):
    settings, store, host = live
    _, start = echo_server
    make_user(db, "live")
    job_id = make_job(db, target=HOST_SIDE)
    from scanner_common.models import Scan

    db.query(Scan).update({Scan.port_preset: "custom", Scan.custom_ports: "9,8099,8443"})
    db.commit()
    run_job(settings, store, host, job_id, on_up=start)
    j = job_row(db, job_id)
    assert j.status == "done", j.error
    assert j.exit_ip == FAKE_EXIT_IP
    assert sorted(p.port for p in db.query(PortResult).filter_by(job_id=job_id)) == [8099, 8443]
    assert not leftover_holders()
    assert f"vh{job_id}" not in os.popen("ip -o link").read()


def test_live_fail_closed_without_route(db, live, echo_server):
    settings, store, host = live
    make_user(db, "live2")
    job_id = make_job(db, target=HOST_SIDE)
    run_job(settings, store, host, job_id, routed=False, on_up=echo_server[1])
    j = job_row(db, job_id)
    assert j.status == "failed" and "verification failed" in j.error
    assert db.query(PortResult).count() == 0
    assert not leftover_holders()


def test_live_fail_closed_same_ip(db, live, echo_server):
    settings, store, host = live
    handler, start = echo_server
    handler.reply = REAL_HOST_IP
    make_user(db, "live3")
    job_id = make_job(db, target=HOST_SIDE)
    run_job(settings, store, host, job_id, on_up=start)
    j = job_row(db, job_id)
    assert j.status == "failed" and "same as the host" in j.error
    assert not leftover_holders()
