"""Worker job flow with a fake command runner: exact commands, fail-closed behaviour, teardown, timeouts.

Nothing here touches real namespaces or networks; see tests/integration for a live test.
"""
from __future__ import annotations

import asyncio
import json
import os
import struct
from pathlib import Path

import pytest
from conftest import make_user
from test_exitconf import OVPN_OK, WG_OK

from scanner_common.config import Settings
from scanner_common.crypto import encrypt_json
from scanner_common.exitconf import parse_openvpn, parse_wireguard
from scanner_common.models import Exit, PortResult, Scan, ScanJob, utcnow
from scanworker import netns as netns_mod
from scanworker import runner as runner_mod
from scanworker import tunnels as tunnels_mod
from scanworker.cmd import CommandError, CommandRunner, Result
from scanworker.httpmini import Proxy
from scanworker.proxyscan import ProxyAuthError, scan_ports
from scanworker.runner import HostIPCache, JobRunner
from scanworker.store import Store

FIX = (Path(__file__).parent / "fixtures" / "nmap_basic.xml").read_bytes()
HOST_IP = "203.0.113.200"
EXIT_IP = "198.51.100.9"
NS_PID = 4242


class FakeProc:
    def __init__(self, stdout: bytes = b"", stderr: bytes = b"", rc: int = 0, hang: bool = False, pid: int = 999_999):
        self.stdout = asyncio.StreamReader()
        self.stderr = asyncio.StreamReader()
        self.stdout.feed_data(stdout)
        self.stderr.feed_data(stderr)
        if not hang:
            self.stdout.feed_eof()
            self.stderr.feed_eof()
        self.hang = hang
        self._rc = rc
        self.returncode = None
        self.pid = pid
        self.killed = False
        self._done = asyncio.Event()

    async def wait(self):
        if self.hang and not self.killed:
            await self._done.wait()
        if self.returncode is None:
            self.returncode = self._rc
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -9
        self._done.set()
        self.stdout.feed_eof()
        self.stderr.feed_eof()


class FakeRunner(CommandRunner):
    def __init__(self, exit_ip=EXIT_IP, ipcheck_ok=True, fail=None, nmap_xml=FIX, nmap_hang=False, nmap_rc=0, nmap_console=b""):
        self.calls: list[tuple[str, list[str], int | None]] = []
        self.exit_ip, self.ipcheck_ok, self.fail = exit_ip, ipcheck_ok, fail
        self.nmap_xml, self.nmap_hang, self.nmap_rc = nmap_xml, nmap_hang, nmap_rc
        self.procs: list[FakeProc] = []
        self.nmap_console = nmap_console
        self.files_seen: dict[str, str] = {}

    async def run(self, argv, *, ns_pid=None, timeout=60, check=True, input=None):
        self.calls.append(("run", list(argv), ns_pid))
        if argv[:2] == ["wg", "setconf"]:
            self.files_seen["wg.conf"] = Path(argv[3]).read_text()
        if self.fail and self.fail(argv):
            if check:
                raise CommandError(argv, 1, "simulated failure")
            return Result(1, "", "simulated failure")
        if "scanworker.nshelper" in argv:
            sub = argv[argv.index("scanworker.nshelper") + 1]
            if sub == "ipcheck":
                if not self.ipcheck_ok:
                    return Result(1, json.dumps({"ok": False, "error": "URLError: no route"}), "")
                return Result(0, json.dumps({"ok": True, "ip": self.exit_ip}), "")
            body = json.dumps({"country_name": "Netherlands", "country_code": "NL", "asn": "AS1136", "org": "KPN"})
            return Result(0, json.dumps({"ok": True, "status": 200, "body": body}), "")
        if argv[:2] == ["wg", "show"]:
            return Result(0, "peerkey\t1796302478\n", "")
        return Result(0, "", "")

    async def spawn(self, argv, *, ns_pid=None, stdout=None, stderr=None):
        self.calls.append(("spawn", list(argv), ns_pid))
        if argv[0] == "unshare":
            p = FakeProc(stdout=b"ready\n", hang=True, pid=NS_PID)
        elif argv[0] == "nmap":
            xml_path = argv[argv.index("-oX") + 1]
            if xml_path == "-":
                out = self.nmap_xml
            else:  # like real nmap: XML to the file (only when it completes), console lines on stdout
                out = self.nmap_console
                if not self.nmap_hang and not self.nmap_rc:
                    Path(xml_path).write_bytes(self.nmap_xml)
            p = FakeProc(stdout=out, hang=self.nmap_hang, rc=self.nmap_rc, stderr=b"nmap error" if self.nmap_rc else b"")
        else:
            p = FakeProc(hang=True)
        self.procs.append(p)
        return p

    def spawned(self, name: str):
        return [c for c in self.calls if c[0] == "spawn" and c[1][0] == name]

    def ran(self, *prefix: str):
        return [c for c in self.calls if c[0] == "run" and tuple(c[1][: len(prefix)]) == prefix]


@pytest.fixture(autouse=True)
def fake_kill(monkeypatch):
    async def kill(proc, grace=5.0):
        if hasattr(proc, "kill"):
            proc.kill()

    for mod in (netns_mod, runner_mod, tunnels_mod):
        monkeypatch.setattr(mod, "kill_process", kill)


@pytest.fixture()
def settings(tmp_path):
    return Settings(app_encryption_key=os.environ["APP_ENCRYPTION_KEY"], workdir=str(tmp_path / "work"),
                    geo_provider="ipapi", ip_echo_url="https://echo.example/", tunnel_up_timeout_s=5)


@pytest.fixture()
def store(app):
    from app import database

    return Store(database.session_factory(), "test-worker")


def host_cache(settings, ip=HOST_IP, fail=False):
    async def fetch():
        if fail:
            raise OSError("no network")
        return ip

    return HostIPCache(settings, fetch=fetch)


def make_job(db, *, exit_type="wireguard", config=None, kind="scan", target="8.8.4.4", timeout_s=60, udp=False, port_preset="all"):
    u = db.query(__import__("scanner_common.models", fromlist=["User"]).User).first() or make_user(db, "owner")
    if config is None:
        if exit_type == "wireguard":
            config = {"wg": parse_wireguard(WG_OK).to_dict()}
        elif exit_type == "openvpn":
            config = {"ovpn": parse_openvpn(OVPN_OK).text, "username": "u", "password": "p"}
        else:
            config = {"scheme": "socks5", "host": "127.0.0.1", "port": 1, "username": None, "password": None}
    ex = Exit(owner_id=u.id, name=f"{exit_type}-exit", type=exit_type, config_enc=encrypt_json(config))
    db.add(ex)
    db.flush()
    scan_id = None
    if kind == "scan":
        s = Scan(user_id=u.id, target_ip=target, port_preset=port_preset, custom_ports="", timing="T4", service_detection=False,
                 udp=udp, timeout_s=timeout_s, ack_permission=True, ack_text="ack", ack_at=utcnow())
        db.add(s)
        db.flush()
        scan_id = s.id
    job = ScanJob(kind=kind, scan_id=scan_id, exit_id=ex.id, exit_name=ex.name, exit_type=exit_type, timeout_s=timeout_s, status="running")
    db.add(job)
    db.commit()
    return job.id


def job_row(db, job_id) -> ScanJob:
    db.expire_all()
    return db.get(ScanJob, job_id)


def assert_nmap_only_in_namespace(fr: FakeRunner):
    for kind, argv, ns in fr.calls:
        if "nmap" in argv[0]:
            assert ns == NS_PID, f"nmap ran outside the job namespace: {argv}"


# ------------------------------------------------------------------------------ happy path


def test_wireguard_scan_end_to_end(db, store, settings):
    job_id = make_job(db)
    fr = FakeRunner()
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))

    j = job_row(db, job_id)
    assert j.status == "done", j.error
    assert j.exit_ip == EXIT_IP and j.host_ip == HOST_IP and j.exit_country == "Netherlands"
    assert [(p.port, p.state) for p in db.query(PortResult).filter_by(job_id=job_id).order_by(PortResult.port)] == [
        (22, "open"), (80, "open"), (443, "open"), (8443, "open|filtered")]
    assert json.loads(j.summary_json)["extraports"][0]["count"] == 65531
    scan = db.get(Scan, j.scan_id)
    assert scan.status == "done"

    seq = [(c[0], c[1][0], c[1][1] if len(c[1]) > 1 else "", c[2]) for c in fr.calls]
    iface = f"wgj{job_id}"
    # namespace first, then the interface is created in the worker namespace, configured, and moved in
    assert seq[0][:2] == ("spawn", "unshare")
    assert fr.calls[0][1][:5] == ["unshare", "--user", "--map-root-user", "--net", "--"]
    assert fr.ran("ip", "link", "add", iface, "type", "wireguard")[0][2] is None
    assert fr.ran("ip", "link", "set", iface, "netns", str(NS_PID))[0][2] is None
    for prefix in (("ip", "-4", "address", "add"), ("ip", "-4", "route", "add", "default", "dev", iface), ("ip", "-6", "route", "add", "default")):
        calls = fr.ran(*prefix)
        assert calls and all(c[2] == NS_PID for c in calls), prefix
    # routes are only ever changed inside the namespace
    for kind, argv, ns in fr.calls:
        if argv[:2] in (["ip", "route"], ["ip", "-4"], ["ip", "-6"]):
            assert ns == NS_PID
    # verification happened before nmap
    names = [c[1][0] if c[1][0] != os.sys.executable else c[1][3] for c in fr.calls]
    assert names.index("ipcheck") < names.index("nmap")
    nmap_argv = fr.spawned("nmap")[0][1]
    assert nmap_argv[-1] == "8.8.4.4" and "-sS" in nmap_argv and "-p-" in nmap_argv and "--open" in nmap_argv
    assert_nmap_only_in_namespace(fr)
    # the private key was written for wg setconf only, then removed with the work dir
    assert "PrivateKey" in fr.files_seen["wg.conf"] and "PostUp" not in fr.files_seen["wg.conf"]
    assert not os.path.exists(os.path.join(settings.workdir, f"job-{job_id}"))
    # teardown: holder killed
    assert fr.procs[0].killed


def test_exit_test_job_records_result_without_scanning(db, store, settings):
    job_id = make_job(db, kind="test")
    fr = FakeRunner()
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    assert job_row(db, job_id).status == "done"
    ex = db.query(Exit).one()
    assert ex.last_test_ok and ex.last_test_ip == EXIT_IP and ex.last_test_country == "Netherlands"
    assert ex.last_test_country_code == "NL" and "AS1136" in ex.last_test_asn and ex.last_test_same_as_host is False
    assert not fr.spawned("nmap")


# ------------------------------------------------------------------------------ fail closed


def test_same_ip_as_host_refuses_to_scan(db, store, settings):
    job_id = make_job(db)
    fr = FakeRunner(exit_ip=HOST_IP)
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "failed" and "same as the host" in j.error
    assert not fr.spawned("nmap")
    assert fr.procs[0].killed


def test_same_ip_marks_exit_test(db, store, settings):
    job_id = make_job(db, kind="test")
    asyncio.run(JobRunner(settings, store, FakeRunner(exit_ip=HOST_IP), host_cache(settings)).run(job_id))
    ex = db.query(Exit).one()
    db.refresh(ex)
    assert ex.last_test_ok is False and ex.last_test_same_as_host is True


def test_unverifiable_tunnel_refuses_to_scan(db, store, settings):
    job_id = make_job(db)
    fr = FakeRunner(ipcheck_ok=False)
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "failed" and "verification failed" in j.error
    assert not fr.spawned("nmap")


def test_unknown_host_ip_refuses_before_creating_namespace(db, store, settings):
    job_id = make_job(db)
    fr = FakeRunner()
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings, fail=True)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "failed" and "host's own public IP" in j.error
    assert not fr.calls


def test_configured_host_ip_is_also_refused(db, store, settings):
    settings.host_public_ip = "198.51.100.9"  # == EXIT_IP: e.g. a second public IP of the host
    job_id = make_job(db)
    fr = FakeRunner()
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "failed" and "same as the host" in j.error
    assert not fr.spawned("nmap")


def test_configured_host_ip_used_when_detection_fails(db, store, settings):
    settings.host_public_ip = "203.0.113.200"
    job_id = make_job(db)
    fr = FakeRunner()
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings, fail=True)).run(job_id))
    assert job_row(db, job_id).status == "done"


def test_tunnel_setup_failure_cleans_up(db, store, settings):
    job_id = make_job(db)
    fr = FakeRunner(fail=lambda argv: argv[:2] == ["wg", "setconf"])
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "failed" and "simulated failure" in j.error
    assert not fr.spawned("nmap")
    assert fr.ran("ip", "link", "del", f"wgj{job_id}")  # leftover interface removed
    assert fr.procs[0].killed  # namespace destroyed
    assert not os.path.exists(os.path.join(settings.workdir, f"job-{job_id}"))


def test_ipv6_target_without_ipv6_route_fails(db, store, settings):
    cfg = parse_wireguard(WG_OK.replace("Address = 10.2.0.2/32, fd00::2/128", "Address = 10.2.0.2/32"))
    job_id = make_job(db, config={"wg": cfg.to_dict()}, target="2606:4700:4700::1111")
    fr = FakeRunner()
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "failed" and "IPv6" in j.error
    assert not fr.spawned("nmap")


def test_tampered_stored_openvpn_config_is_rejected(db, store, settings):
    evil = {"ovpn": OVPN_OK.replace("verb 3", "script-security 2\nup /bin/sh"), "username": "u", "password": "p"}
    job_id = make_job(db, exit_type="openvpn", config=evil)
    fr = FakeRunner()
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "failed" and "failed validation" in j.error
    assert not fr.spawned("openvpn") and not fr.spawned("nmap")


def test_tampered_stored_wireguard_config_is_rejected(db, store, settings):
    cfg = parse_wireguard(WG_OK).to_dict()
    cfg["allowed_ips"] = ["10.0.0.0/8"]  # would not route the scan through the tunnel
    job_id = make_job(db, config={"wg": cfg})
    fr = FakeRunner()
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    assert job_row(db, job_id).status == "failed"
    assert not fr.spawned("nmap")


# ------------------------------------------------------------------------------ nmap problems, timeout, cancel


def test_worker_rechecks_private_targets(db, store, settings):
    job_id = make_job(db, target="192.168.1.10")
    fr = FakeRunner()
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "failed" and "target rejected" in j.error
    assert not fr.calls


def test_nmap_error_fails_job(db, store, settings):
    job_id = make_job(db)
    fr = FakeRunner(nmap_xml=b"", nmap_rc=1)
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "failed" and "nmap exited with code 1" in j.error
    assert fr.procs[0].killed


def test_timeout_kills_nmap_and_tears_down(db, store, settings):
    job_id = make_job(db, timeout_s=1)
    fr = FakeRunner(nmap_hang=True)
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "timeout"
    nmap_proc = [p for c, p in zip([c for c in fr.calls if c[0] == "spawn"], fr.procs) if c[1][0] == "nmap"][0]
    assert nmap_proc.killed and fr.procs[0].killed


def test_cancel_running_job(db, store, settings):
    job_id = make_job(db)
    fr = FakeRunner(nmap_hang=True)

    async def go():
        t = asyncio.create_task(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
        for _ in range(100):
            await asyncio.sleep(0.02)
            if fr.spawned("nmap"):
                break
        t.cancel()
        await t

    asyncio.run(go())
    j = job_row(db, job_id)
    assert j.status == "cancelled"
    assert all(p.killed for p in fr.procs)
    assert db.get(Scan, j.scan_id).status == "cancelled"


def test_udp_phase_runs_second_nmap(db, store, settings):
    job_id = make_job(db, udp=True)
    fr = FakeRunner()
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    argvs = [c[1] for c in fr.spawned("nmap")]
    assert len(argvs) == 2 and "-sS" in argvs[0] and "-sU" in argvs[1]
    assert_nmap_only_in_namespace(fr)


# ------------------------------------------------------------------------------ queue


def test_claim_order_and_recovery(db, store):
    a = make_job(db)
    b = make_job(db, kind="test")
    db.query(ScanJob).update({ScanJob.status: "queued"})
    db.commit()
    assert store.claim_next() == b  # tests first
    assert store.claim_next() == a
    assert store.claim_next() is None
    assert store.recover_stale() == 2
    assert {j.status for j in db.query(ScanJob).all()} == {"failed"}
    db.expire_all()


# ------------------------------------------------------------------------------ OpenVPN


def test_openvpn_command_has_no_script_hooks(settings):
    from scanworker.tunnels import OpenVPNTunnel, parse_state_line

    t = OpenVPNTunnel(CommandRunner(), None, "client\n", "u", "p", 7, "/work/job-7", 30, "1.1.1.1")
    argv = t.command()
    assert "--ifconfig-noexec" in argv and "--route-noexec" in argv
    assert argv[argv.index("--script-security") + 1] == "1"
    for bad in ("--up", "--down", "--plugin", "--route-up"):
        assert bad not in argv
    st = parse_state_line(">STATE:1796302478,CONNECTED,SUCCESS,10.8.0.6,198.51.100.1,1194,,,fd00::1000")
    assert st["state"] == "CONNECTED" and st["local_ip"] == "10.8.0.6" and st["local_ip6"] == "fd00::1000"
    assert parse_state_line("garbage") is None


# ------------------------------------------------------------------------------ proxies


async def _fake_socks5(open_ports: set[int], auth: tuple[str, str] | None = None):
    async def handle(reader, writer):
        try:
            ver, n = await reader.readexactly(2)
            methods = await reader.readexactly(n)
            if auth:
                if 2 not in methods:
                    writer.write(b"\x05\xff")
                    return
                writer.write(b"\x05\x02")
                await reader.readexactly(1)
                u = await reader.readexactly((await reader.readexactly(1))[0])
                p = await reader.readexactly((await reader.readexactly(1))[0])
                ok = (u.decode(), p.decode()) == auth
                writer.write(b"\x01" + (b"\x00" if ok else b"\x01"))
                if not ok:
                    return
            else:
                writer.write(b"\x05\x00")
            hdr = await reader.readexactly(4)
            alen = 4 if hdr[3] == 1 else 16
            await reader.readexactly(alen)
            (port,) = struct.unpack("!H", await reader.readexactly(2))
            rep = 0 if port in open_ports else 5
            writer.write(b"\x05" + bytes([rep]) + b"\x00\x01" + b"\x00" * 6)
            await writer.drain()
        except asyncio.IncompleteReadError:
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


def test_proxy_connect_scan_against_fake_socks5():
    async def go():
        server, port = await _fake_socks5({22, 443})
        async with server:
            res, counts = await scan_ports(Proxy("socks5", "127.0.0.1", port), "203.0.113.7", list(range(1, 501)), "T4", 50)
        return res, counts

    res, counts = asyncio.run(go())
    assert [p.port for p in res] == [22, 443]
    assert counts == {"closed": 498}


def test_proxy_auth_failure_is_reported():
    async def go():
        server, port = await _fake_socks5({22}, auth=("user", "right"))
        async with server:
            with pytest.raises(ProxyAuthError):
                await scan_ports(Proxy("socks5", "127.0.0.1", port, "user", "wrong"), "203.0.113.7", [22, 23], "T4", 10)
            ok, _ = await scan_ports(Proxy("socks5", "127.0.0.1", port, "user", "right"), "203.0.113.7", [22, 23], "T4", 10)
        return ok

    assert [p.port for p in asyncio.run(go())] == [22]


def test_proxy_job_end_to_end(db, store, settings, monkeypatch):
    async def go():
        server, port = await _fake_socks5({80})
        cfg = {"scheme": "socks5", "host": "127.0.0.1", "port": port, "username": None, "password": None}
        job_id = make_job(db, exit_type="proxy", config=cfg, port_preset="top1000")
        db.query(Scan).update({Scan.port_preset: "custom", Scan.custom_ports: "79-81"})
        db.commit()
        calls = []

        def fake_echo(urls, proxy=None, timeout=10, **kw):
            calls.append(proxy)
            return EXIT_IP

        monkeypatch.setattr(runner_mod, "fetch_public_ip_any", fake_echo)
        monkeypatch.setattr(runner_mod, "http_get", lambda url, proxy=None, timeout=10: (200, b'{"country_name":"Germany"}'))
        fr = FakeRunner()
        async with server:
            await JobRunner(settings, store, fr, host_cache(settings)).run(job_id)
        return job_id, fr, calls

    job_id, fr, calls = asyncio.run(go())
    j = job_row(db, job_id)
    assert j.status == "done", j.error
    assert all(p is not None for p in calls)  # exit IP was checked *through* the proxy
    assert [p.port for p in db.query(PortResult).filter_by(job_id=job_id)] == [80]
    assert j.exit_country == "Germany"
    assert not fr.calls  # no nmap, no namespaces: nothing is sent from the host directly
    assert "connect scan" in j.warnings


def test_proxy_same_ip_refused(db, store, settings, monkeypatch):
    job_id = make_job(db, exit_type="proxy")
    monkeypatch.setattr(runner_mod, "fetch_public_ip_any", lambda urls, proxy=None, timeout=10, **kw: HOST_IP)
    asyncio.run(JobRunner(settings, store, FakeRunner(), host_cache(settings)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "failed" and "same as the host" in j.error
    assert db.query(PortResult).count() == 0


# ------------------------------------------------------------------------------ Direct exit


@pytest.fixture()
def fake_host_http(monkeypatch):
    body = json.dumps({"country_name": "United Kingdom", "country_code": "GB", "asn": "AS31898", "org": "Oracle"}).encode()
    monkeypatch.setattr(runner_mod, "http_get", lambda url, **kw: (200, body))


def test_direct_exit_scans_from_worker_without_namespace(db, store, settings, fake_host_http):
    job_id = make_job(db, exit_type="direct", config={})
    fr = FakeRunner()
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "done", j.error
    assert j.exit_ip == HOST_IP  # the server's own IP is expected here, not refused
    nmaps = fr.spawned("nmap")
    assert nmaps and all(ns is None for _, _, ns in nmaps)
    assert not fr.spawned("unshare") and not fr.ran("ip", "link")  # no namespace, no tunnel
    assert {p.port for p in j.ports}


def test_direct_exit_test_records_server_ip(db, store, settings, fake_host_http):
    job_id = make_job(db, exit_type="direct", config={}, kind="test")
    fr = FakeRunner()
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    assert job_row(db, job_id).status == "done"
    ex = db.get(Exit, job_row(db, job_id).exit_id)
    db.refresh(ex)
    assert ex.last_test_ok and ex.last_test_ip == HOST_IP and ex.last_test_country_code == "GB"
    assert not ex.last_test_same_as_host
    assert not fr.spawned("nmap")


def test_direct_exit_runs_even_if_ip_unknown(db, store, settings, fake_host_http):
    job_id = make_job(db, exit_type="direct", config={})
    asyncio.run(JobRunner(settings, store, FakeRunner(), host_cache(settings, fail=True)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "done" and "public IP" in (j.warnings or "")


def test_direct_exit_refused_when_disabled(db, store, settings, fake_host_http):
    settings.direct_exit = False
    job_id = make_job(db, exit_type="direct", config={})
    fr = FakeRunner()
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "failed" and "disabled" in j.error
    assert not fr.spawned("nmap")


def test_vpn_exit_still_refuses_host_ip_with_direct_enabled(db, store, settings):
    assert settings.direct_exit
    job_id = make_job(db)
    fr = FakeRunner(exit_ip=HOST_IP)
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    assert job_row(db, job_id).status == "failed" and not fr.spawned("nmap")


# ------------------------------------------------------------------------------ diagnostics


def _xml_all_open(n: int) -> bytes:
    ports = "\n".join(f'<port protocol="tcp" portid="{p}"><state state="open" reason="syn-ack"/><service name="x"/></port>' for p in range(1, n + 1))
    return (f'<?xml version="1.0"?><nmaprun><host><status state="up"/><ports>{ports}</ports></host>'
            f'<runstats><finished elapsed="10"/></runstats></nmaprun>').encode()


def test_exit_that_answers_every_port_is_flagged(db, store, settings):
    job_id = make_job(db, port_preset="top1000")
    asyncio.run(JobRunner(settings, store, FakeRunner(nmap_xml=_xml_all_open(1000)), host_cache(settings)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "done" and "answered for 1000 TCP ports" in (j.warnings or "")


def test_normal_results_are_not_flagged(db, store, settings):
    job_id = make_job(db)
    asyncio.run(JobRunner(settings, store, FakeRunner(), host_cache(settings)).run(job_id))
    assert "answered for" not in (job_row(db, job_id).warnings or "")


def test_ipcheck_falls_back_to_next_echo_service(db, store, settings):
    settings.ip_echo_url = "https://blocked.example/,https://echo2.example/"

    class FirstEchoBlocked(FakeRunner):
        async def run(self, argv, **kw):
            if "ipcheck" in argv and "https://blocked.example/" in argv:
                self.calls.append(("run", list(argv), kw.get("ns_pid")))
                return Result(1, json.dumps({"ok": False, "error": "TimeoutError: timed out"}), "")
            return await super().run(argv, **kw)

    job_id = make_job(db)
    fr = FirstEchoBlocked()
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    assert job_row(db, job_id).status == "done"
    assert fr.spawned("nmap")


def test_wireguard_without_handshake_gets_a_clear_error(db, store, settings):
    class NoHandshake(FakeRunner):
        async def run(self, argv, **kw):
            if argv[:2] == ["wg", "show"]:
                self.calls.append(("run", list(argv), kw.get("ns_pid")))
                return Result(0, "peerkey\t0\n", "")
            return await super().run(argv, **kw)

    job_id = make_job(db)
    fr = NoHandshake(ipcheck_ok=False)
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "failed" and "never answered the handshake" in j.error
    assert not fr.spawned("nmap")


def test_job_outcome_is_logged(db, store, settings, caplog):
    job_id = make_job(db)
    with caplog.at_level("INFO", logger="worker.runner"):
        asyncio.run(JobRunner(settings, store, FakeRunner(ipcheck_ok=False), host_cache(settings)).run(job_id))
    assert any(f"job {job_id} (wireguard-exit) finished: failed" in r.getMessage() for r in caplog.records)


class DiagRunner(FakeRunner):
    """IP check fails until `fix` happens (an MTU change or a DNS server switch); diag returns `diag`."""

    def __init__(self, diag: dict, fix: str | None = None, **kw):
        super().__init__(**kw)
        self.diag, self.fix, self.fixed = diag, fix, False

    async def run(self, argv, **kw):
        if "scanworker.nshelper" in argv and "diag" in argv:
            self.calls.append(("run", list(argv), kw.get("ns_pid")))
            return Result(0, json.dumps({"ok": True, "diag": self.diag}), "")
        if argv[:3] == ["ip", "link", "set"] and "mtu" in argv and argv[argv.index("mtu") + 1] == "1280":
            self.fixed = self.fixed or self.fix == "mtu"
        if "ipcheck" in argv:
            dns = argv[argv.index("--dns") + 1]
            if self.fix == "dns" and dns == "1.1.1.1":
                self.fixed = True
            if not self.fixed:
                self.calls.append(("run", list(argv), kw.get("ns_pid")))
                return Result(1, json.dumps({"ok": False, "error": "TimeoutError: timed out"}), "")
        return await super().run(argv, **kw)


MTU_DIAG = {"dns": "ok (20 ms)", "tcp": "ok (30 ms)", "http": "ok exit 198.51.100.9 (40 ms)", "https": "failed (TimeoutError)"}


def test_mtu_problem_is_detected_and_fixed(db, store, settings):
    job_id = make_job(db)
    fr = DiagRunner(MTU_DIAG, fix="mtu")
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "done", j.error
    assert "MTU lowered to 1280" in (j.warnings or "")
    assert fr.ran("ip", "link", "set", "dev")
    assert_nmap_only_in_namespace(fr)


def test_dead_dns_server_falls_back(db, store, settings):
    job_id = make_job(db)
    fr = DiagRunner({"dns": "failed (TimeoutError)", "tcp": "ok (30 ms)", "http": "ok exit 198.51.100.9 (40 ms)", "https": "ok (90 ms)"}, fix="dns")
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "done", j.error
    assert "DNS server did not answer" in (j.warnings or "")


def test_no_traffic_through_tunnel_is_explained(db, store, settings):
    job_id = make_job(db)
    dead = {"dns": "failed (TimeoutError)", "tcp": "failed (TimeoutError)", "http": "failed (TimeoutError)", "https": "failed (TimeoutError)"}
    fr = DiagRunner(dead)
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "failed" and "no traffic passes through it" in j.error and "verification failed" in j.error
    assert not fr.spawned("nmap")


def test_still_failing_after_mtu_retry_fails_closed(db, store, settings):
    job_id = make_job(db)
    fr = DiagRunner(MTU_DIAG, fix=None)
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "failed" and "even with MTU 1280" in j.error
    assert not fr.spawned("nmap")


def test_nshelper_diag_step_formats():
    from scanworker import nshelper

    assert nshelper._step(lambda: None).startswith("ok (")
    assert nshelper._step(lambda: "exit 1.2.3.4").startswith("ok exit 1.2.3.4 (")
    assert nshelper._step(lambda: (_ for _ in ()).throw(TimeoutError())) == "failed (TimeoutError)"



# ------------------------------------------------------------------------------ partial results, progress, tuning

CONSOLE = (b"Starting Nmap 7.94\n"
           b"Discovered open port 443/tcp on 8.8.4.4\n"
           b"SYN Stealth Scan Timing: About 23.50% done; ETC: 14:55 (0:12:34 remaining)\n"
           b"Discovered open port 22/tcp on 8.8.4.4\n")


def test_timeout_keeps_ports_found_so_far(db, store, settings):
    job_id = make_job(db, timeout_s=1)
    fr = FakeRunner(nmap_hang=True, nmap_console=CONSOLE)
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "timeout"
    assert sorted(p.port for p in j.ports) == [22, 443]
    assert "did not finish: 2 open port(s)" in (j.warnings or "")
    assert fr.procs[-1].killed or any(p.killed for p in fr.procs)


def test_progress_and_discoveries_are_logged(db, store, settings):
    from scanner_common.models import JobEvent

    job_id = make_job(db)
    asyncio.run(JobRunner(settings, store, FakeRunner(nmap_console=CONSOLE), host_cache(settings)).run(job_id))
    msgs = [e.message for e in db.query(JobEvent).filter_by(job_id=job_id)]
    assert "found open port 443/tcp" in msgs
    assert any("TCP scan 24% done, about 0:12:34 remaining" in m for m in msgs)
    assert job_row(db, job_id).status == "done"


def test_tunnel_scans_are_tuned_but_direct_is_not(db, store, settings, fake_host_http):
    fr = FakeRunner()
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(make_job(db)))
    vpn_argv = fr.spawned("nmap")[0][1]
    assert vpn_argv[vpn_argv.index("--max-rate") + 1] == "100" and vpn_argv[vpn_argv.index("--max-retries") + 1] == "2"
    assert "--min-rate" not in vpn_argv  # a floor would keep flooding a choked VPN connection table
    assert vpn_argv[vpn_argv.index("-oX") + 1].endswith("tcp.xml") and "-v" in vpn_argv
    fr2 = FakeRunner()
    asyncio.run(JobRunner(settings, store, fr2, host_cache(settings)).run(make_job(db, exit_type="direct", config={})))
    direct_argv = fr2.spawned("nmap")[0][1]
    assert "--max-rate" not in direct_argv and "--min-rate" not in direct_argv and "--max-retries" not in direct_argv


def test_partial_column_in_matrix():
    from scanner_common.diff import UNKNOWN, Cell, Column, build_matrix

    done = Column("1", "direct", ok=True, ports={("tcp", 22): Cell("open"), ("tcp", 80): Cell("open")})
    part = Column("2", "vpn", ok=False, partial=True, ports={("tcp", 22): Cell("open")})
    m = build_matrix([done, part])
    assert [(r.port, [c.state for c in r.cells], r.differs) for r in m.rows] == [
        (22, ["open", "open"], False), (80, ["open", UNKNOWN], False)]


# ------------------------------------------------------------------------------ tunnel watchdog


class DyingTunnel(FakeRunner):
    """The tunnel works for the initial IP check, then dies: 'alive' probes (and later IP checks) fail."""

    def __init__(self, alive=False, ipcheck_after_ok=True, **kw):
        super().__init__(**kw)
        self.alive, self.ipcheck_after_ok, self.ipchecks = alive, ipcheck_after_ok, 0

    async def run(self, argv, **kw):
        if "scanworker.nshelper" in argv and "alive" in argv:
            self.calls.append(("run", list(argv), kw.get("ns_pid")))
            return Result(0 if self.alive else 1, json.dumps({"ok": self.alive}), "")
        if "ipcheck" in argv:
            self.ipchecks += 1
            if self.ipchecks > 1 and not self.ipcheck_after_ok:
                self.calls.append(("run", list(argv), kw.get("ns_pid")))
                return Result(1, json.dumps({"ok": False, "error": "TimeoutError: timed out"}), "")
        return await super().run(argv, **kw)


def test_watchdog_stops_nmap_when_tunnel_dies_and_keeps_found_ports(db, store, settings):
    settings.tunnel_watchdog_s = 0.01
    job_id = make_job(db, timeout_s=30)
    fr = DyingTunnel(nmap_hang=True, nmap_console=CONSOLE)
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "failed" and "tunnel stopped passing traffic" in j.error
    assert sorted(p.port for p in j.ports) == [22, 443]  # found before it died: kept
    assert any(p.killed for p in fr.procs if p.hang)
    assert len([c for c in fr.calls if "alive" in c[1]]) >= 3


def test_watchdog_leaves_a_healthy_tunnel_alone(db, store, settings):
    settings.tunnel_watchdog_s = 0.01
    job_id = make_job(db)
    fr = DyingTunnel(alive=True)
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    assert job_row(db, job_id).status == "done"


def test_tunnel_dead_after_scan_is_a_failure_not_done(db, store, settings):
    job_id = make_job(db)
    fr = DyingTunnel(alive=True, ipcheck_after_ok=False, nmap_console=CONSOLE)
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "failed" and "stopped passing traffic before the scan ended" in j.error
    assert j.ports  # the open ports nmap did report are kept (shown as partial)


def test_direct_exit_has_no_watchdog(db, store, settings, fake_host_http):
    settings.tunnel_watchdog_s = 0.01
    fr = DyingTunnel()
    job_id = make_job(db, exit_type="direct", config={})
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    assert job_row(db, job_id).status == "done"
    assert not [c for c in fr.calls if "alive" in c[1]]


def test_tuning_args():
    from scanworker.nmapcmd import tuning_args

    assert tuning_args(0, 2, 100) == ["--max-rate", "100", "--max-retries", "2"]
    assert tuning_args(300, 2, 100) == ["--max-rate", "100", "--min-rate", "100", "--max-retries", "2"]  # floor never above cap
    assert tuning_args(0, -1, 0) == []
