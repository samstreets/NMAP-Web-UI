"""Worker entry point: poll the DB queue and run up to MAX_PARALLEL_EXITS jobs at once."""
from __future__ import annotations

import asyncio
import logging
import os
import signal
import socket
import time

from sqlalchemy import inspect

from scanner_common.config import get_settings
from scanner_common.db import make_engine, make_sessionmaker
from scanner_common.redact import setup_logging

from .cmd import CommandRunner
from .janitor import run_janitor
from .lookup import LookupFetchError, run_lookup
from .runner import JobRunner
from .store import Store
from scanner_common.crypto import check_key

log = logging.getLogger("worker")

HEARTBEAT_S = 3
MAX_PARALLEL_LOOKUPS = 4


def wait_for_schema(engine, timeout: float = 300) -> None:
    deadline = time.monotonic() + timeout
    while True:
        try:
            if inspect(engine).has_table("scan_jobs"):
                return
        except Exception as exc:  # DB file may not exist yet: the web container creates it
            log.info("waiting for database: %s", type(exc).__name__)
        if time.monotonic() > deadline:
            raise SystemExit("database schema not available; is the web service running?")
        time.sleep(3)


class Worker:
    def __init__(self):
        self.settings = get_settings()
        check_key()  # refuse to start with a bad APP_ENCRYPTION_KEY
        self.worker_id = self.settings.worker_id or socket.gethostname()
        engine = make_engine(self.settings.database_url, must_exist=True)
        wait_for_schema(engine)
        self.store = Store(make_sessionmaker(engine), self.worker_id)
        self.cmd = CommandRunner()
        self.runner = JobRunner(self.settings, self.store, self.cmd)
        self.tasks: dict[int, asyncio.Task] = {}
        self.lookups: dict[int, asyncio.Task] = {}
        self.stopping = asyncio.Event()

    async def _supervise(self, job_id: int) -> None:
        """Run a job while heartbeating and watching for cancellation."""
        task = asyncio.create_task(self.runner.run(job_id))
        try:
            while not task.done():
                done, _ = await asyncio.wait({task}, timeout=HEARTBEAT_S)
                if done:
                    break
                cancel = await asyncio.to_thread(self.store.heartbeat, job_id)
                if cancel or self.stopping.is_set():
                    log.info("job %s: cancelling", job_id)
                    task.cancel()
                    # JobRunner.run catches the cancellation, tears down and records the result
                    await asyncio.wait({task}, timeout=60)
                    break
        finally:
            if not task.done():
                task.cancel()

    async def _lookup(self, lookup_id: int, ip: str) -> None:
        """Run one IP lookup (cheap HTTP/DNS queries, no tunnel) and store the result."""
        result, error = None, ""
        try:
            result, warnings = await asyncio.wait_for(run_lookup(ip, self.settings), self.settings.lookup_timeout_s * 3 + 5)
            if warnings:
                result["warnings"] = warnings
        except asyncio.TimeoutError:
            error = "lookup timed out"
        except Exception as exc:  # noqa: BLE001 - recorded on the lookup, details in the log
            error = str(exc) if isinstance(exc, LookupFetchError) else f"internal error ({type(exc).__name__}); see worker log"
            if not isinstance(exc, LookupFetchError):
                log.exception("lookup %s crashed", lookup_id)
        await asyncio.to_thread(self.store.finish_lookup, lookup_id, result=result, error=error)
        log.info("lookup %s finished%s", lookup_id, f": {error}" if error else "")

    async def _poll_lookups(self) -> None:
        for lid, t in list(self.lookups.items()):
            if t.done():
                self.lookups.pop(lid)
        while len(self.lookups) < MAX_PARALLEL_LOOKUPS:
            try:
                claimed = await asyncio.to_thread(self.store.claim_lookup)
            except Exception as exc:  # e.g. the web container has not applied the migration yet
                log.debug("lookup poll failed: %s", type(exc).__name__)
                return
            if claimed is None:
                return
            lid, ip = claimed
            self.lookups[lid] = asyncio.create_task(self._lookup(lid, ip))

    async def run(self) -> None:
        os.makedirs(self.settings.workdir, mode=0o700, exist_ok=True)
        await run_janitor(self.cmd, self.settings.workdir)
        n = await asyncio.to_thread(self.store.recover_stale)
        if n:
            log.warning("marked %d interrupted job(s) as failed", n)
        log.info("worker %s ready (max %d parallel exits)", self.worker_id, self.settings.max_parallel_exits)
        while not self.stopping.is_set():
            for jid, t in list(self.tasks.items()):
                if t.done():
                    self.tasks.pop(jid)
                    if t.exception():
                        log.error("job %s supervisor error: %s", jid, t.exception())
            await self._poll_lookups()
            while len(self.tasks) < self.settings.max_parallel_exits:
                try:
                    jid = await asyncio.to_thread(self.store.claim_next)
                except Exception as exc:
                    log.warning("queue poll failed: %s", type(exc).__name__)
                    jid = None
                if jid is None:
                    break
                log.info("claimed job %s", jid)
                self.tasks[jid] = asyncio.create_task(self._supervise(jid))
            try:
                await asyncio.wait_for(self.stopping.wait(), 1.0)
            except asyncio.TimeoutError:
                pass
        log.info("stopping: cancelling %d running job(s)", len(self.tasks))
        if self.tasks:
            await asyncio.wait(self.tasks.values(), timeout=90)
        if self.lookups:
            await asyncio.wait(self.lookups.values(), timeout=30)
        await run_janitor(self.cmd, self.settings.workdir)


def main() -> None:
    settings = get_settings()
    setup_logging(settings.log_level)
    worker = Worker()
    loop = asyncio.new_event_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, worker.stopping.set)
    try:
        loop.run_until_complete(worker.run())
    finally:
        loop.close()


if __name__ == "__main__":
    main()
