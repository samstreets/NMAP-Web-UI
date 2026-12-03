"""Bringing WireGuard and OpenVPN tunnels up *into* a job namespace.

In both cases the tunnel device is created in the worker's own namespace, where the
encrypted transport socket stays, and then moved into the job namespace, where the
plaintext traffic is. Routes and addresses are only ever configured inside the job
namespace; the worker's own routing table is never touched.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import re
from dataclasses import dataclass, field

from scanner_common.exitconf import WireGuardConfig

from .cmd import CommandRunner, kill_process
from .netns import JobNamespace

log = logging.getLogger("worker.tunnel")


class TunnelError(Exception):
    pass


@dataclass
class TunnelInfo:
    iface: str
    dns: list[str] = field(default_factory=list)
    ipv4: bool = False
    ipv6: bool = False


def write_secret_file(path: str, content: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(content)


# --------------------------------------------------------------------------- WireGuard


class WireGuardTunnel:
    def __init__(self, runner: CommandRunner, ns: JobNamespace, cfg: WireGuardConfig, job_id: int, workdir: str):
        self.runner, self.ns, self.cfg, self.workdir = runner, ns, cfg, workdir
        self.iface = f"wgj{job_id}"
        self.created = False

    async def up(self) -> TunnelInfo:
        conf_path = os.path.join(self.workdir, "wg.conf")
        write_secret_file(conf_path, self.cfg.to_setconf())
        r, pid = self.runner, self.ns.pid
        assert pid is not None
        await r.run(["ip", "link", "add", self.iface, "type", "wireguard"])
        self.created = True
        await r.run(["wg", "setconf", self.iface, conf_path])
        os.unlink(conf_path)  # the key now only lives in the kernel
        await r.run(["ip", "link", "set", self.iface, "netns", str(pid)])

        info = TunnelInfo(iface=self.iface, dns=list(self.cfg.dns))
        for addr in self.cfg.addresses:
            fam = "-6" if ipaddress.ip_interface(addr).version == 6 else "-4"
            await r.run(["ip", fam, "address", "add", addr, "dev", self.iface], ns_pid=pid)
        await r.run(["ip", "link", "set", self.iface, "mtu", str(self.cfg.mtu or 1420), "up"], ns_pid=pid)
        has4 = any(ipaddress.ip_interface(a).version == 4 for a in self.cfg.addresses)
        has6 = any(ipaddress.ip_interface(a).version == 6 for a in self.cfg.addresses)
        if has4 and self.cfg.has_ipv4_default():
            await r.run(["ip", "-4", "route", "add", "default", "dev", self.iface], ns_pid=pid)
            info.ipv4 = True
        if has6 and self.cfg.has_ipv6_default():
            await r.run(["ip", "-6", "route", "add", "default", "dev", self.iface], ns_pid=pid)
            info.ipv6 = True
        if not (info.ipv4 or info.ipv6):
            raise TunnelError("WireGuard config gives no usable default route (Address and AllowedIPs families do not match)")
        return info

    async def handshake_ok(self) -> bool:
        res = await self.runner.run(["wg", "show", self.iface, "latest-handshakes"], ns_pid=self.ns.pid, check=False)
        m = re.search(r"\s(\d+)\s*$", res.stdout.strip())
        return bool(m and int(m.group(1)) > 0)

    async def down(self) -> None:
        if self.created:
            # Only exists here if moving it into the namespace failed; otherwise it dies with the namespace.
            await self.runner.run(["ip", "link", "del", self.iface], check=False, timeout=10)
        conf_path = os.path.join(self.workdir, "wg.conf")
        if os.path.exists(conf_path):
            os.unlink(conf_path)


# --------------------------------------------------------------------------- OpenVPN


_STATE_RE = re.compile(r"^(\d+),([A-Z_]+),([^,]*),([^,]*),([^,]*),([^,]*),([^,]*),([^,]*),?([^,\r\n]*)")


def parse_state_line(line: str) -> dict | None:
    """Parse a management-interface state line: time,STATE,desc,local_ip,remote_ip,port,laddr,lport,local_ip6."""
    line = line.strip()
    if line.startswith(">STATE:"):
        line = line[len(">STATE:"):]
    m = _STATE_RE.match(line)
    if not m:
        return None
    return {"state": m.group(2), "desc": m.group(3), "local_ip": m.group(4), "remote_ip": m.group(5), "local_ip6": m.group(9) or ""}


class OpenVPNTunnel:
    def __init__(self, runner: CommandRunner, ns: JobNamespace, config_text: str, username: str | None, password: str | None,
                 job_id: int, workdir: str, connect_timeout: float, dns_fallback: str):
        self.runner, self.ns, self.workdir = runner, ns, workdir
        self.config_text, self.username, self.password = config_text, username, password
        self.iface = f"tunj{job_id}"
        self.connect_timeout = connect_timeout
        self.dns_fallback = dns_fallback
        self.proc: asyncio.subprocess.Process | None = None
        self.mgmt = os.path.join(workdir, "mgmt.sock")
        self.moved = False

    def command(self) -> list[str]:
        argv = [
            "openvpn",
            "--config", os.path.join(self.workdir, "client.ovpn"),
            # everything below overrides the (already sanitised) config
            "--dev", self.iface, "--dev-type", "tun",
            "--ifconfig-noexec", "--route-noexec",  # never touch the worker's own interfaces/routes
            "--script-security", "1",  # no user scripts can be defined anyway; 1 = no external scripts
            "--management", self.mgmt, "unix",
            "--auth-nocache", "--auth-retry", "none",
            "--connect-retry-max", "2", "--verb", "3",
            "--pull-filter", "ignore", "dhcp-option",
        ]
        if self.username is not None:
            argv += ["--auth-user-pass", os.path.join(self.workdir, "auth.txt")]
        return argv

    async def up(self) -> TunnelInfo:
        write_secret_file(os.path.join(self.workdir, "client.ovpn"), self.config_text)
        if self.username is not None:
            write_secret_file(os.path.join(self.workdir, "auth.txt"), f"{self.username}\n{self.password or ''}\n")
        self.proc = await self.runner.spawn(self.command(), stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        state = await self._wait_connected()
        for f in ("auth.txt", "client.ovpn"):
            p = os.path.join(self.workdir, f)
            if os.path.exists(p):
                os.unlink(p)

        pid = self.ns.pid
        assert pid is not None
        r = self.runner
        await r.run(["ip", "link", "set", self.iface, "netns", str(pid)])
        self.moved = True
        info = TunnelInfo(iface=self.iface, dns=[self.dns_fallback])
        await r.run(["ip", "link", "set", self.iface, "up"], ns_pid=pid)
        if state.get("local_ip"):
            ipaddress.IPv4Address(state["local_ip"])
            await r.run(["ip", "-4", "address", "add", f"{state['local_ip']}/32", "dev", self.iface], ns_pid=pid)
            await r.run(["ip", "-4", "route", "add", "default", "dev", self.iface], ns_pid=pid)
            info.ipv4 = True
        if state.get("local_ip6"):
            ip6 = state["local_ip6"].split("/")[0]
            ipaddress.IPv6Address(ip6)
            await r.run(["ip", "-6", "address", "add", f"{ip6}/128", "dev", self.iface, "nodad"], ns_pid=pid)
            await r.run(["ip", "-6", "route", "add", "default", "dev", self.iface], ns_pid=pid)
            info.ipv6 = True
        if not (info.ipv4 or info.ipv6):
            raise TunnelError("OpenVPN connected but no tunnel address was assigned")
        return info

    async def _wait_connected(self) -> dict:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.connect_timeout
        last = ""
        while loop.time() < deadline:
            if self.proc and self.proc.returncode is not None:
                raise TunnelError(f"openvpn exited with code {self.proc.returncode} ({last or 'before connecting'}); check the config/credentials")
            if os.path.exists(self.mgmt):
                try:
                    st = await self._query_state()
                except (OSError, asyncio.TimeoutError):
                    st = None
                if st:
                    last = st["state"]
                    if st["state"] == "CONNECTED":
                        if st["desc"] != "SUCCESS":
                            raise TunnelError(f"openvpn connected with errors: {st['desc'][:80]}")
                        return st
                    if st["state"] in ("EXITING",):
                        raise TunnelError("openvpn is exiting (authentication or TLS failure?)")
            await asyncio.sleep(1)
        raise TunnelError(f"openvpn did not connect within {int(self.connect_timeout)}s (last state: {last or 'none'})")

    async def _query_state(self) -> dict | None:
        reader, writer = await asyncio.wait_for(asyncio.open_unix_connection(self.mgmt), 3)
        try:
            writer.write(b"state\r\n")
            await writer.drain()
            result = None
            while True:
                line = (await asyncio.wait_for(reader.readline(), 3)).decode("utf-8", "replace")
                if not line or line.startswith("END"):
                    break
                if line.startswith(">"):
                    continue  # real-time notifications
                st = parse_state_line(line)
                if st:
                    result = st
            return result
        finally:
            writer.close()

    async def down(self) -> None:
        if self.proc is not None:
            await kill_process(self.proc, grace=3.0)
        if not self.moved:
            await self.runner.run(["ip", "link", "del", self.iface], check=False, timeout=10)
        for f in ("auth.txt", "client.ovpn", "mgmt.sock"):
            p = os.path.join(self.workdir, f)
            if os.path.exists(p):
                os.unlink(p)
