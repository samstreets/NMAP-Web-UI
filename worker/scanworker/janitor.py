"""Startup cleanup: leftover processes, tunnel interfaces and work directories from a previous run."""
from __future__ import annotations

import logging
import os
import re
import shutil
import signal

from .cmd import CommandRunner
from .netns import HOLDER_MARKER

log = logging.getLogger("worker.janitor")

IFACE_RE = re.compile(r"^(wgj|tunj)\d+$")


def _cmdline(pid: str) -> str:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return f.read().replace(b"\x00", b" ").decode("utf-8", "replace")
    except OSError:
        return ""


def kill_leftover_processes(workdir: str) -> int:
    me = os.getpid()
    n = 0
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) == me:
            continue
        cl = _cmdline(pid)
        if HOLDER_MARKER in cl or (f"{workdir}/job-" in cl and "openvpn" in cl):
            try:
                os.kill(int(pid), signal.SIGKILL)
                n += 1
            except OSError:
                pass
    return n


async def delete_leftover_interfaces(runner: CommandRunner) -> int:
    res = await runner.run(["ip", "-o", "link", "show"], check=False)
    n = 0
    for line in res.stdout.splitlines():
        parts = line.split(":", 2)
        if len(parts) < 2:
            continue
        name = parts[1].strip().split("@")[0]
        if IFACE_RE.match(name):
            await runner.run(["ip", "link", "del", name], check=False)
            n += 1
    return n


def clean_workdir(workdir: str) -> int:
    n = 0
    if not os.path.isdir(workdir):
        return 0
    for entry in os.listdir(workdir):
        if entry.startswith("job-"):
            shutil.rmtree(os.path.join(workdir, entry), ignore_errors=True)
            n += 1
    return n


async def run_janitor(runner: CommandRunner, workdir: str) -> None:
    procs = kill_leftover_processes(workdir)
    ifaces = await delete_leftover_interfaces(runner)
    dirs = clean_workdir(workdir)
    if procs or ifaces or dirs:
        log.warning("janitor: killed %d process(es), removed %d interface(s), %d work dir(s)", procs, ifaces, dirs)
