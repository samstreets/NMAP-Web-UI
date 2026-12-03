"""Per-job network namespace.

A holder process is started with ``unshare --user --map-root-user --net``; the new network
namespace (owned by a fresh user namespace) lives as long as that process does. The worker
container therefore needs only CAP_NET_ADMIN (to create the tunnel interface in its own
namespace and move it into the job namespace) plus a seccomp profile that permits
unshare/setns; it does not need CAP_SYS_ADMIN or privileged mode.

Inside the new namespace there is nothing but ``lo`` until the worker moves the tunnel
interface in. There is no veth pair and no route to the host network, so traffic in the
namespace can only leave through the tunnel. If the tunnel is missing, nothing leaves at all.
"""
from __future__ import annotations

import asyncio
import logging
import sys

from .cmd import CommandRunner, kill_process

log = logging.getLogger("worker.netns")

HOLDER_MARKER = "scanworker-holder"


class NamespaceError(Exception):
    pass


class JobNamespace:
    def __init__(self, runner: CommandRunner, job_id: int):
        self.runner = runner
        self.job_id = job_id
        self.holder: asyncio.subprocess.Process | None = None
        self.pid: int | None = None

    async def create(self, timeout: float = 10) -> int:
        holder_code = "import sys,time;print('ready',flush=True);time.sleep(10**9)"
        self.holder = await self.runner.spawn(
            ["unshare", "--user", "--map-root-user", "--net", "--", sys.executable, "-c", holder_code, HOLDER_MARKER, str(self.job_id)],
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            line = await asyncio.wait_for(self.holder.stdout.readline(), timeout)
        except asyncio.TimeoutError:
            line = b""
        if line.strip() != b"ready":
            err = b""
            try:
                err = await asyncio.wait_for(self.holder.stderr.read(500), 1)
            except Exception:
                pass
            await self.destroy()
            raise NamespaceError(
                "could not create a network namespace (is unshare permitted? see README: seccomp profile / user namespaces): "
                + err.decode("utf-8", "replace").strip()[:200]
            )
        self.pid = self.holder.pid
        await self.runner.run(["ip", "link", "set", "lo", "up"], ns_pid=self.pid)
        return self.pid

    async def destroy(self) -> None:
        """Kill the holder; the kernel then destroys the namespace and every virtual interface in it."""
        if self.holder is not None:
            await kill_process(self.holder, grace=1.0)
        self.holder = None
        self.pid = None
