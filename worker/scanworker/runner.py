"""Executes one job (exit test or scan) end to end, failing closed.

Order of operations for a VPN exit:
  1. determine the host's real public IP (root namespace, cached)
  2. create an empty network namespace (only `lo`)
  3. bring the tunnel up and move its interface into the namespace
  4. VERIFY from inside the namespace: the public IP is reachable and differs from the host IP
  5. (scan jobs) run nmap inside the namespace, parse XML
  6. re-check the exit IP, tear everything down (always, in `finally`)

If step 4 does not succeed, nmap is never started. Because the namespace has no route to
the host network, a failed tunnel means no connectivity at all, never a fallback to the
host's IP.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import sys
import time
from dataclasses import dataclass, field

from scanner_common.config import Settings
from scanner_common.exitconf import ConfigError, ProxyConfig, WireGuardConfig, parse_openvpn, parse_wireguard
from scanner_common.diff import answers_everything
from scanner_common.models import EXIT_DIRECT, EXIT_OPENVPN, EXIT_PROXY, EXIT_WIREGUARD, JOB_CANCELLED, JOB_DONE, JOB_FAILED, JOB_TEST, JOB_TIMEOUT
from scanner_common.nmapxml import NmapParseError, NmapResult, PortInfo, parse_nmap_xml, parse_progress
from scanner_common.redact import redact
from scanner_common.validators import ValidationError, validate_target

from . import geo
from .cmd import CommandError, CommandRunner, kill_process
from .httpmini import Proxy, fetch_public_ip_any, http_get
from .netns import JobNamespace, NamespaceError
from .nmapcmd import build_tcp_args, build_udp_args, proxy_port_list, service_name, tuning_args
from .proxyscan import ProxyAuthError, scan_ports
from .store import Store
from .tunnels import OpenVPNTunnel, TunnelError, WireGuardTunnel

log = logging.getLogger("worker.runner")


class JobFailed(Exception):
    """A user-visible failure; the message must not contain secrets."""


DISCOVERED_RE = re.compile(r"Discovered open port (\d+)/(tcp|udp) on ")
STATS_RE = re.compile(r"About ([\d.]+)% done(?:; ETC: \S+ \((\d+:\d+:\d+) remaining\))?")


TUNNEL_DIED_HINT = ("Usually the VPN server's per-client connection table filled up (every probe to a filtered port "
                    "occupies an entry for ~2 minutes) and it now drops all new traffic: lower TUNNEL_NMAP_MAX_RATE, or "
                    "scan fewer ports (top 1000 or a custom list). If the handshake later fails too, the provider has "
                    "blocked the key: generate a fresh config.")
WATCHDOG_FAILURES = 3


class HostIPCache:
    """The host's real public IP(s): detected via IP_ECHO_URL (cached) plus any HOST_PUBLIC_IP values."""

    def __init__(self, settings: Settings, fetch=None):
        self.settings = settings
        self._ip: str | None = None
        self._at = 0.0
        self._lock = asyncio.Lock()
        self._fetch = fetch or (lambda: asyncio.to_thread(fetch_public_ip_any, settings.ip_echo_urls(), timeout=10))

    async def get(self) -> list[str]:
        configured = self.settings.host_public_ip_list()
        async with self._lock:
            if not (self._ip and time.monotonic() - self._at < self.settings.host_ip_cache_s):
                try:
                    self._ip = await self._fetch()
                    self._at = time.monotonic()
                except Exception as exc:
                    if not configured:
                        raise JobFailed(f"could not determine the host's own public IP ({type(exc).__name__}); refusing to scan "
                                        "because the exit could not be verified against it (set HOST_PUBLIC_IP if the host "
                                        "cannot reach IP_ECHO_URL)") from None
                    log.warning("host IP detection failed (%s); using HOST_PUBLIC_IP only", type(exc).__name__)
                    self._ip = None
            return list(dict.fromkeys(([self._ip] if self._ip else []) + configured))


@dataclass
class JobContext:
    job: dict
    workdir: str
    warnings: list[str] = field(default_factory=list)
    # open ports known so far (finished phases + "Discovered open port" lines): kept if the job stops early
    partial: dict = field(default_factory=dict)
    progress_pct: float = 0.0
    started: float = field(default_factory=time.monotonic)
    tunnel_dead: str = ""  # set when the tunnel stopped passing traffic; results after that are worthless


class JobRunner:
    def __init__(self, settings: Settings, store: Store, runner: CommandRunner | None = None, host_ip: HostIPCache | None = None):
        self.settings = settings
        self.store = store
        self.cmd = runner or CommandRunner()
        self.host_ip = host_ip or HostIPCache(settings)

    # ------------------------------------------------------------------ helpers

    def _log(self, ctx: JobContext, msg: str) -> None:
        self.store.event(ctx.job["id"], ctx.job["scan_id"], msg)
        log.info("job %s: %s", ctx.job["id"], redact(msg))

    async def ns_ipcheck(self, ns_pid: int, dns: str) -> str:
        """Public IP as seen from inside the namespace; tries each IP_ECHO_URL in turn."""
        errors = []
        for url in self.settings.ip_echo_urls():
            res = await self.cmd.run(
                [sys.executable, "-m", "scanworker.nshelper", "ipcheck", "--url", url, "--dns", dns, "--timeout", "10"],
                ns_pid=ns_pid, check=False, timeout=30,
            )
            try:
                d = json.loads(res.stdout.strip().splitlines()[-1])
            except (ValueError, IndexError):
                errors.append(f"{url}: no response")
                continue
            if d.get("ok"):
                return d["ip"]
            errors.append(f"{url}: {d.get('error', '')[:80]}")
        raise JobFailed("tunnel verification failed: no IP echo service was reachable through the tunnel ("
                        + "; ".join(errors)[:300] + ")")

    async def ns_fetch(self, ns_pid: int, dns: str, url: str) -> str | None:
        res = await self.cmd.run([sys.executable, "-m", "scanworker.nshelper", "fetch", "--url", url, "--dns", dns, "--timeout", "10"],
                                 ns_pid=ns_pid, check=False, timeout=30)
        try:
            d = json.loads(res.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return None
        return d.get("body") if d.get("ok") and d.get("status") == 200 else None

    async def ns_diag(self, ns_pid: int, dns: str) -> dict:
        res = await self.cmd.run([sys.executable, "-m", "scanworker.nshelper", "diag", "--dns", dns, "--timeout", "6"],
                                 ns_pid=ns_pid, check=False, timeout=60)
        try:
            return json.loads(res.stdout.strip().splitlines()[-1]).get("diag") or {}
        except (ValueError, IndexError, AttributeError):
            return {}

    async def _diagnose_and_recover(self, ctx: JobContext, pid: int, dns: str, iface: str, first: JobFailed) -> tuple[str, str]:
        """The tunnel is up (handshake done) but the IP check failed: find out where it breaks, and fix
        the two common, safe-to-fix causes (unreachable DNS server, too-large MTU) before giving up."""
        d = await self.ns_diag(pid, dns)
        summary = ", ".join(f"{k} {v}" for k, v in d.items()) or "diagnostics unavailable"
        self._log(ctx, f"IP check failed; tunnel diagnostics: {summary}")
        ok = {k: v.startswith("ok") for k, v in d.items()}
        if ok.get("tcp"):
            if d.get("dns", "").startswith("failed") and dns != self.settings.dns_fallback:
                self._log(ctx, f"DNS server {dns} not answering through the tunnel; retrying with {self.settings.dns_fallback}")
                dns = self.settings.dns_fallback
                try:
                    ip = await self.ns_ipcheck(pid, dns)
                    ctx.warnings.append(f"the config's DNS server did not answer; used {dns} instead")
                    return ip, dns
                except JobFailed:
                    pass
            self._log(ctx, "small packets pass but larger ones may not: retrying with MTU 1280")
            await self.cmd.run(["ip", "link", "set", "dev", iface, "mtu", "1280"], ns_pid=pid, check=False)
            try:
                ip = await self.ns_ipcheck(pid, dns)
                ctx.warnings.append("large packets were dropped in this tunnel; MTU lowered to 1280 for this job "
                                    "(add 'MTU = 1280' under [Interface] in the config to skip this retry)")
                return ip, dns
            except JobFailed:
                pass
            raise JobFailed("tunnel verification failed: the tunnel is up and plain TCP works, but HTTPS to the IP check "
                            f"services keeps failing even with MTU 1280 ({summary})") from None
        if not any(ok.values()) and d:
            raise JobFailed("tunnel verification failed: the tunnel is up but no traffic passes through it: the provider is "
                            "dropping this key's traffic (blocked, expired or rate-limited after scanning), or Address/AllowedIPs "
                            f"in the config are wrong. Try a freshly generated config. ({summary})") from None
        raise JobFailed(f"{first} [{summary}]") from None

    def _partial_results(self, ctx: JobContext) -> tuple[list[PortInfo] | None, dict | None]:
        if not ctx.partial:
            return None, None
        ports = list(ctx.partial.values())
        ctx.warnings.append(f"the scan did not finish: {len(ports)} open port(s) were found before it stopped; "
                            "every other port is unknown, not closed")
        return ports, {"partial": True}

    def verify_exit_ip(self, exit_ip: str, host_ips: list[str]) -> None:
        if not exit_ip:
            raise JobFailed("tunnel verification failed: no exit IP")
        if not host_ips:
            raise JobFailed("host IP unknown; refusing to scan")
        if exit_ip in host_ips:
            raise JobFailed(f"exit IP {exit_ip} is the same as the host's real IP; refusing to scan (the exit is not routing traffic)")

    # ------------------------------------------------------------------ entry

    async def run(self, job_id: int) -> None:
        job = await asyncio.to_thread(self.store.load_job, job_id)
        workdir = os.path.join(self.settings.workdir, f"job-{job_id}")
        os.makedirs(workdir, mode=0o700, exist_ok=True)
        ctx = JobContext(job=job, workdir=workdir)
        if job.get("stage2_udp_skipped"):
            ctx.warnings.append("two-stage scan: this exit only re-checks TCP ports from stage 1; UDP was not scanned here")
        status, error, ports, summary = JOB_FAILED, "", None, None
        try:
            if job["exit"] is None:
                raise JobFailed("the exit for this job was deleted")
            if job["scan"] and job["scan"]["cancel_requested"]:
                raise asyncio.CancelledError()
            if job["scan"]:
                try:  # defence in depth: the web app validated this already
                    validate_target(job["scan"]["target"], self.settings.allow_private)
                except ValidationError as exc:
                    raise JobFailed(f"target rejected: {exc}") from None
            ports, summary = await asyncio.wait_for(self._run(ctx), job["timeout_s"])
            status = JOB_DONE
        except asyncio.TimeoutError:
            status, error = JOB_TIMEOUT, f"timed out after {job['timeout_s'] // 60} min; the tunnel and scan were torn down"
            ports, summary = self._partial_results(ctx)
        except asyncio.CancelledError:
            status, error = JOB_CANCELLED, "cancelled"
            ports, summary = self._partial_results(ctx)
        except JobFailed as exc:
            error = str(exc)
            if ctx.tunnel_dead:
                ports, summary = self._partial_results(ctx)
        except (TunnelError, NamespaceError, ProxyAuthError, NmapParseError) as exc:
            error = str(exc)
        except ConfigError as exc:
            error = f"stored exit config failed validation, refusing to use it: {exc}"
        except CommandError as exc:
            error = f"command failed: {exc}"
        except Exception as exc:  # unexpected: keep details in the log only
            log.exception("job %s crashed", job_id)
            error = f"internal error ({type(exc).__name__}); see worker log"
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
        if job["kind"] == JOB_TEST and status != JOB_DONE:
            await asyncio.to_thread(self.store.record_exit_test, job["exit_id"], ok=False, error=error,
                                    same_as_host=True if "same as the host" in error else None)
        self.store.event(job_id, job["scan_id"], f"finished: {status}{(' - ' + error) if error else ''}", kind="status")
        log.log(logging.INFO if status == JOB_DONE else logging.WARNING, "job %s (%s) finished: %s%s%s", job_id,
                (job["exit"] or {}).get("name", "?"), status, f" - {redact(error)}" if error else "",
                f" [{len(ctx.warnings)} warning(s): {redact('; '.join(ctx.warnings))[:300]}]" if ctx.warnings else "")
        await asyncio.to_thread(self.store.finish, job_id, status, error=error, warnings=ctx.warnings, ports=ports, summary=summary)

    async def _run(self, ctx: JobContext) -> tuple[list[PortInfo] | None, dict | None]:
        etype = ctx.job["exit"]["type"]
        if etype == EXIT_PROXY:
            return await self._run_proxy(ctx)
        if etype in (EXIT_WIREGUARD, EXIT_OPENVPN):
            return await self._run_vpn(ctx)
        if etype == EXIT_DIRECT:
            return await self._run_direct(ctx)
        raise JobFailed(f"unsupported exit type {etype}")

    # ------------------------------------------------------------------ VPN exits

    def _make_tunnel(self, ctx: JobContext, ns: JobNamespace):
        ex = ctx.job["exit"]
        cfg = ex["config"]
        if ex["type"] == EXIT_WIREGUARD:
            wg = WireGuardConfig.from_dict(cfg["wg"])
            parse_wireguard(_wg_roundtrip(wg))  # re-validate the stored config before using it
            return WireGuardTunnel(self.cmd, ns, wg, ctx.job["id"], ctx.workdir)
        ov = parse_openvpn(cfg["ovpn"])  # re-sanitise: a tampered DB row cannot add script directives
        return OpenVPNTunnel(self.cmd, ns, ov.text, cfg.get("username"), cfg.get("password"), ctx.job["id"], ctx.workdir,
                             self.settings.tunnel_up_timeout_s, self.settings.dns_fallback)

    async def _run_vpn(self, ctx: JobContext):
        job = ctx.job
        self._log(ctx, "checking host public IP")
        host_ips = await self.host_ip.get()
        await asyncio.to_thread(self.store.set_fields, job["id"], host_ip=",".join(host_ips)[:64])

        ns = JobNamespace(self.cmd, job["id"])
        tunnel = None
        try:
            self._log(ctx, "creating network namespace")
            pid = await ns.create()
            tunnel = self._make_tunnel(ctx, ns)
            self._log(ctx, f"bringing up {job['exit']['type']} tunnel")
            info = await asyncio.wait_for(tunnel.up(), self.settings.tunnel_up_timeout_s + 15)
            dns = (info.dns or [self.settings.dns_fallback])[0]

            self._log(ctx, "verifying exit IP from inside the namespace")
            try:
                exit_ip = await self.ns_ipcheck(pid, dns)
            except JobFailed as first:
                if hasattr(tunnel, "handshake_ok") and not await tunnel.handshake_ok():
                    raise JobFailed("the WireGuard server never answered the handshake: its endpoint is unreachable or "
                                    "blocked from here, or the key/config is no longer valid (regenerate it with the provider)") from None
                exit_ip, dns = await self._diagnose_and_recover(ctx, pid, dns, info.iface, first)
            self.verify_exit_ip(exit_ip, host_ips)  # FAIL CLOSED
            gi = await geo.lookup(exit_ip, self.settings, lambda url: self.ns_fetch(pid, dns, url))
            await asyncio.to_thread(self.store.set_fields, job["id"], exit_ip=exit_ip, **({"exit_country": gi.country} if gi.country else {}))
            self._log(ctx, f"tunnel verified: exit IP {exit_ip}{' (' + gi.country + ')' if gi.country else ''}")

            if job["kind"] == JOB_TEST:
                await asyncio.to_thread(self.store.record_exit_test, job["exit_id"], ok=True, ip=exit_ip, country=gi.country,
                                        country_code=gi.country_code, asn=gi.asn, same_as_host=False)
                return None, {"exit_ip": exit_ip}

            scan = job["scan"]
            target_v6 = ":" in scan["target"]
            if target_v6 and not info.ipv6:
                raise JobFailed("target is IPv6 but this exit has no IPv6 route")
            if not target_v6 and not info.ipv4:
                raise JobFailed("target is IPv4 but this exit has no IPv4 route")

            all_ports, extraports, elapsed = await self._nmap_phases(ctx, pid)

            # re-verify the exit after the scan: detects a tunnel that dropped mid-scan
            try:
                after = await self.ns_ipcheck(pid, dns)
                if after != exit_ip:
                    ctx.warnings.append(f"exit IP changed during the scan ({exit_ip} -> {after})")
            except JobFailed:
                ctx.tunnel_dead = "after the scan"
                raise JobFailed("the tunnel stopped passing traffic before the scan ended (it failed the IP check right "
                                "after), so ports reported as not open cannot be trusted; ports found open are kept. "
                                + TUNNEL_DIED_HINT) from None
            if hasattr(tunnel, "handshake_ok") and not await tunnel.handshake_ok():
                ctx.warnings.append("no WireGuard handshake recorded")
            filtered = sum(e.get("count", 0) for e in extraports if e.get("state") == "filtered")
            if not all_ports and filtered > 0:
                ctx.warnings.append("no open ports and everything filtered: the VPN provider may be blocking this traffic")
            self._log(ctx, f"scan finished: {len(all_ports)} open port(s)")
            return all_ports, {"extraports": extraports, "elapsed": elapsed, "exit_ip": exit_ip}
        finally:
            if tunnel is not None:
                try:
                    await asyncio.shield(tunnel.down())
                except Exception as exc:  # pragma: no cover
                    log.warning("job %s: tunnel teardown error: %s", job["id"], redact(str(exc)))
            await asyncio.shield(ns.destroy())
            self.store.event(job["id"], job["scan_id"], "namespace and tunnel torn down")

    async def _nmap_phases(self, ctx: JobContext, ns_pid: int | None) -> tuple[list[PortInfo], list[dict], float]:
        """TCP (and optionally UDP) nmap runs; inside the job namespace, or in the worker's own one for Direct."""
        scan = ctx.job["scan"]
        tuning = (tuning_args(self.settings.tunnel_nmap_min_rate, self.settings.tunnel_nmap_max_retries, self.settings.tunnel_nmap_max_rate)
                  if ns_pid is not None else [])
        phases = [("tcp", build_tcp_args(scan["target"], scan["port_preset"], scan["custom_ports"], scan["timing"], scan["service_detection"],
                                         xml_path=os.path.join(ctx.workdir, "tcp.xml"), tuning=tuning))]
        if scan["udp"]:
            phases.append(("udp", build_udp_args(scan["target"], scan["timing"], xml_path=os.path.join(ctx.workdir, "udp.xml"), tuning=tuning)))
        all_ports: list[PortInfo] = []
        extraports: list[dict] = []
        elapsed = 0.0
        for i, (label, argv) in enumerate(phases):
            lo, hi = (0, 80) if len(phases) > 1 and i == 0 else ((80, 100) if len(phases) > 1 else (0, 100))
            self._log(ctx, f"running {label.upper()} scan: {' '.join(argv[:-1])} <target>")
            res = await self._run_nmap(ctx, argv, ns_pid, lo, hi)
            all_ports.extend(res.ports)
            for p in res.ports:  # full details replace the "Discovered" placeholders
                ctx.partial[(p.proto, p.port)] = p
            for ep in res.extraports:
                ep.setdefault("proto", label)
                extraports.append(ep)
            elapsed += res.elapsed or 0
            if res.errormsg:
                ctx.warnings.append(f"nmap: {res.errormsg[:200]}")
        self._check_answers_everything(ctx, all_ports, extraports)
        return all_ports, extraports, elapsed

    def _check_answers_everything(self, ctx: JobContext, ports: list[PortInfo], extraports: list[dict]) -> None:
        open_tcp = sum(1 for p in ports if p.proto == "tcp" and p.state == "open")
        if answers_everything(open_tcp, extraports):
            msg = (f"exit answered for {open_tcp} TCP ports: something on the path (e.g. a VPN TCP accelerator) completes "
                   "every handshake itself, so these results are unreliable")
            ctx.warnings.append(msg)
            self._log(ctx, msg)

    # ------------------------------------------------------------------ Direct exit

    async def _run_direct(self, ctx: JobContext):
        """Scan from the worker container's own connection: deliberately NOT tunnelled, so there is no
        host-IP comparison. Only the built-in Direct exit takes this path, and only while DIRECT_EXIT=true."""
        job = ctx.job
        if not self.settings.direct_exit:
            raise JobFailed("the Direct exit is disabled (DIRECT_EXIT=false)")
        exit_ip = ""
        try:
            ips = await self.host_ip.get()
            exit_ip = ips[0] if ips else ""
        except JobFailed:
            ctx.warnings.append("could not determine this server's public IP (IP_ECHO_URL unreachable)")
        gi = geo.GeoInfo()
        if exit_ip:
            gi = await geo.lookup(exit_ip, self.settings, self._host_fetch)
            await asyncio.to_thread(self.store.set_fields, job["id"], exit_ip=exit_ip, host_ip=exit_ip,
                                    **({"exit_country": gi.country} if gi.country else {}))
        self._log(ctx, f"direct exit: scanning from this server's own connection{' (' + exit_ip + ')' if exit_ip else ''}")
        if job["kind"] == JOB_TEST:
            if not exit_ip:
                raise JobFailed("could not determine this server's public IP via IP_ECHO_URL")
            await asyncio.to_thread(self.store.record_exit_test, job["exit_id"], ok=True, ip=exit_ip, country=gi.country,
                                    country_code=gi.country_code, asn=gi.asn, same_as_host=None)
            return None, {"exit_ip": exit_ip}
        all_ports, extraports, elapsed = await self._nmap_phases(ctx, None)
        self._log(ctx, f"scan finished: {len(all_ports)} open port(s)")
        return all_ports, {"extraports": extraports, "elapsed": elapsed, "exit_ip": exit_ip, "direct": True}

    async def _host_fetch(self, url: str) -> str | None:
        try:
            status, body = await asyncio.to_thread(http_get, url, timeout=10)
        except Exception:
            return None
        return body.decode("utf-8", "replace") if status == 200 else None

    async def _run_nmap(self, ctx: JobContext, argv: list[str], ns_pid: int | None, lo: float, hi: float) -> NmapResult:
        xml_path = argv[argv.index("-oX") + 1]
        proto = "udp" if "-sU" in argv else "tcp"
        proc = await self.cmd.spawn(argv, ns_pid=ns_pid)
        chunks: list[str] = []
        last_pct, last_logged = -1.0, -10.0
        watchdog = None
        if ns_pid is not None and self.settings.tunnel_watchdog_s > 0:
            watchdog = asyncio.create_task(self._tunnel_watchdog(ctx, ns_pid, proc))
        try:
            assert proc.stdout is not None
            while True:
                line = await proc.stdout.readline()
                if not line:
                    break
                text = line.decode("utf-8", "replace")
                if xml_path == "-":
                    chunks.append(text)
                    progress = [(pct, "") for _task, pct in parse_progress(text)]
                else:
                    m = DISCOVERED_RE.search(text)
                    if m and m.group(2) == proto:
                        key = (proto, int(m.group(1)))
                        if key not in ctx.partial:
                            ctx.partial[key] = PortInfo(proto=proto, port=key[1], state="open",
                                                        reason="syn-ack" if proto == "tcp" else "udp-response")
                            self._log(ctx, f"found open port {key[1]}/{proto}")
                    progress = [(float(pm.group(1)), pm.group(2) or "") for pm in STATS_RE.finditer(text)]
                for pct, remaining in progress:
                    ctx.progress_pct = pct
                    scaled = lo + (hi - lo) * pct / 100.0
                    if scaled - last_pct >= 1:
                        last_pct = scaled
                        await asyncio.to_thread(self.store.progress, ctx.job["id"], scaled)
                    if pct - last_logged >= 10:
                        last_logged = pct - pct % 10
                        self._log(ctx, f"{proto.upper()} scan {pct:.0f}% done" + (f", about {remaining} remaining" if remaining else ""))
            stderr = (await proc.stderr.read()).decode("utf-8", "replace") if proc.stderr else ""
            rc = await proc.wait()
        except BaseException:
            await kill_process(proc)
            raise
        finally:
            if watchdog is not None:
                watchdog.cancel()
                await asyncio.gather(watchdog, return_exceptions=True)
        if ctx.tunnel_dead:
            raise JobFailed(f"the tunnel stopped passing traffic {ctx.tunnel_dead}; nmap was stopped because every port after "
                            "that would wrongly show as not open. Ports found open before then are kept. " + TUNNEL_DIED_HINT)
        if rc != 0:
            raise JobFailed(f"nmap exited with code {rc}: {redact(stderr.strip())[:300]}")
        if xml_path == "-":
            return parse_nmap_xml("".join(chunks))
        try:
            with open(xml_path, "rb") as fh:
                return parse_nmap_xml(fh.read())
        except FileNotFoundError:
            raise JobFailed("nmap finished but wrote no XML output") from None

    async def _tunnel_watchdog(self, ctx: JobContext, ns_pid: int, proc) -> None:
        """Stop nmap if the tunnel stops carrying traffic (otherwise it 'finishes' with every port filtered)."""
        failures = 0
        while proc.returncode is None:
            await asyncio.sleep(self.settings.tunnel_watchdog_s)
            res = await self.cmd.run([sys.executable, "-m", "scanworker.nshelper", "alive", "--timeout", "8"],
                                     ns_pid=ns_pid, check=False, timeout=40)
            try:
                alive = bool(json.loads(res.stdout.strip().splitlines()[-1]).get("ok"))
            except (ValueError, IndexError, AttributeError):
                alive = False
            failures = 0 if alive else failures + 1
            if not alive:
                self._log(ctx, f"tunnel health check failed ({failures}/{WATCHDOG_FAILURES})")
            if failures >= WATCHDOG_FAILURES:
                mins = (time.monotonic() - ctx.started) / 60
                ctx.tunnel_dead = f"about {mins:.0f} min into the job (scan {ctx.progress_pct:.0f}% done)"
                self._log(ctx, f"tunnel stopped passing traffic {ctx.tunnel_dead}; stopping nmap")
                await kill_process(proc)
                return

    # ------------------------------------------------------------------ proxy exits

    async def _run_proxy(self, ctx: JobContext):
        job = ctx.job
        pc = ProxyConfig.from_dict(job["exit"]["config"])
        proxy = Proxy(pc.scheme, pc.host, pc.port, pc.username, pc.password)
        self._log(ctx, "checking host public IP")
        host_ips = await self.host_ip.get()
        await asyncio.to_thread(self.store.set_fields, job["id"], host_ip=",".join(host_ips)[:64])
        self._log(ctx, f"verifying exit IP through {pc.scheme} proxy")
        try:
            exit_ip = await asyncio.to_thread(fetch_public_ip_any, self.settings.ip_echo_urls(), proxy=proxy, timeout=15)
        except Exception as exc:
            raise JobFailed(f"proxy verification failed: {redact(str(exc))[:200]}") from None
        self.verify_exit_ip(exit_ip, host_ips)  # FAIL CLOSED

        async def fetch(url: str) -> str | None:
            status, body = await asyncio.to_thread(http_get, url, proxy=proxy, timeout=10)
            return body.decode("utf-8", "replace") if status == 200 else None

        gi = await geo.lookup(exit_ip, self.settings, fetch)
        await asyncio.to_thread(self.store.set_fields, job["id"], exit_ip=exit_ip, **({"exit_country": gi.country} if gi.country else {}))
        self._log(ctx, f"proxy verified: exit IP {exit_ip}{' (' + gi.country + ')' if gi.country else ''}")
        if job["kind"] == JOB_TEST:
            await asyncio.to_thread(self.store.record_exit_test, job["exit_id"], ok=True, ip=exit_ip, country=gi.country,
                                    country_code=gi.country_code, asn=gi.asn, same_as_host=False)
            return None, {"exit_ip": exit_ip}

        scan = job["scan"]
        ctx.warnings.append("proxy exit: TCP connect scan through the proxy (no SYN/UDP/OS/version detection)")
        if scan["udp"]:
            ctx.warnings.append("UDP was requested but is not possible through a proxy; skipped")
        if scan["service_detection"]:
            ctx.warnings.append("service/version detection is not possible through a proxy; service names are port-number guesses")
        ports = proxy_port_list(scan["port_preset"], scan["custom_ports"])
        self._log(ctx, f"connect-scanning {len(ports)} port(s) through the proxy")
        start = time.monotonic()

        async def on_progress(pct: float) -> None:
            await asyncio.to_thread(self.store.progress, job["id"], pct)

        open_ports, counts = await scan_ports(proxy, scan["target"], ports, scan["timing"], self.settings.proxy_scan_concurrency, on_progress)
        for p in open_ports:
            p.service = service_name(p.port)
        extraports = [{"state": k, "count": v, "proto": "tcp"} for k, v in sorted(counts.items())]
        if not open_ports and counts.get("filtered", 0) == len(ports):
            ctx.warnings.append("every port was filtered: the proxy may block these ports or be failing")
        self._log(ctx, f"scan finished: {len(open_ports)} open port(s)")
        self._check_answers_everything(ctx, open_ports, extraports)
        return open_ports, {"extraports": extraports, "elapsed": time.monotonic() - start, "exit_ip": exit_ip}


def _wg_roundtrip(wg: WireGuardConfig) -> str:
    lines = ["[Interface]", f"PrivateKey = {wg.private_key}", f"Address = {', '.join(wg.addresses)}"]
    if wg.dns:
        lines.append(f"DNS = {', '.join(wg.dns)}")
    if wg.mtu:
        lines.append(f"MTU = {wg.mtu}")
    lines += ["[Peer]", f"PublicKey = {wg.public_key}"]
    if wg.preshared_key:
        lines.append(f"PresharedKey = {wg.preshared_key}")
    lines += [f"Endpoint = {wg.endpoint}", f"AllowedIPs = {', '.join(wg.allowed_ips)}"]
    if wg.persistent_keepalive:
        lines.append(f"PersistentKeepalive = {wg.persistent_keepalive}")
    return "\n".join(lines) + "\n"
