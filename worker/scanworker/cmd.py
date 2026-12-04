"""Running external commands, optionally inside a job's namespaces.

All commands are passed as argv lists (never through a shell). The CommandRunner can be
replaced with a fake in tests to assert the exact command sequence.
"""
from __future__ import annotations

import asyncio
import logging
import os
import signal
from dataclasses import dataclass

from scanner_common.redact import redact

log = logging.getLogger("worker.cmd")


class CommandError(Exception):
    def __init__(self, argv: list[str], rc: int, stderr: str):
        self.argv, self.rc, self.stderr = argv, rc, stderr
        super().__init__(f"{argv[0]} exited with {rc}: {redact(stderr.strip())[:300]}")


@dataclass
class Result:
    rc: int
    stdout: str
    stderr: str


def ns_prefix(ns_pid: int | None) -> list[str]:
    """nsenter into the job's user + network namespace (as root *inside* that user namespace)."""
    if ns_pid is None:
        return []
    return ["nsenter", f"--target={ns_pid}", "--user", "--net", "--preserve-credentials", "--"]


class CommandRunner:
    async def run(self, argv: list[str], *, ns_pid: int | None = None, timeout: float = 60, check: bool = True,
                  input: bytes | None = None) -> Result:
        full = ns_prefix(ns_pid) + argv
        log.debug("run: %s", redact(" ".join(full)))
        proc = await asyncio.create_subprocess_exec(
            *full, stdin=asyncio.subprocess.PIPE if input is not None else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, start_new_session=True,
        )
        try:
            out, err = await asyncio.wait_for(proc.communicate(input), timeout)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            await kill_process(proc)
            raise
        res = Result(proc.returncode or 0, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"))
        if check and res.rc != 0:
            raise CommandError(full, res.rc, res.stderr or res.stdout)
        return res

    async def spawn(self, argv: list[str], *, ns_pid: int | None = None, stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE) -> asyncio.subprocess.Process:
        full = ns_prefix(ns_pid) + argv
        log.debug("spawn: %s", redact(" ".join(full)))
        return await asyncio.create_subprocess_exec(
            *full, stdin=asyncio.subprocess.DEVNULL, stdout=stdout, stderr=stderr, start_new_session=True,
            limit=4 * 1024 * 1024,  # nmap -sV fingerprints can produce very long XML lines
        )


async def kill_process(proc: asyncio.subprocess.Process, grace: float = 5.0) -> None:
    """SIGTERM the process group, then SIGKILL if it does not exit."""
    if proc.returncode is not None:
        return
    for sig, wait in ((signal.SIGTERM, grace), (signal.SIGKILL, 5.0)):
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            return
        except PermissionError:
            try:
                proc.send_signal(sig)
            except ProcessLookupError:
                return
        try:
            await asyncio.wait_for(proc.wait(), wait)
            return
        except asyncio.TimeoutError:
            continue
