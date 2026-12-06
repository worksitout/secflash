"""Stopping a running job when its scan is cancelled. While a scan's job runs, a CancelWatch thread
asks the database every few seconds whether the scan was cancelled (status "cancelling"). Once it
was, the watch stops the job's tools and keeps stopping new ones until the job returns:

- ZAP: asks zap-control to stop the fixed secflash-zap container (the worker never holds the
  Docker socket); the waiting /run call then returns at once.
- Chromium (Playwright's driver and its browser) and every subprocess tool (nuclei, dnstwist,
  locust, schemathesis, wafw00f, git, osv-scanner, betterleaks, trivy...): every child process of
  the worker is terminated, then killed if it lingers. One job runs per worker process, so its
  children are that job's.

Handlers reach safe points that call check() (save() does, before anything is written), which
raises JobCancelled; worker.main also discards whatever a stopped job was about to save, so a
killed scanner never reads as "nothing found". JobCancelled is a BaseException so a handler's
own `except Exception` can't swallow it. Stopped tools are never reaped here, so the handler's
subprocess call sees the kill signal as its exit status, not a clean 0.
Uses: threading, psutil, app.db, app.models.Scan, worker.jobs.zapcontrol. Used by: worker.main,
worker.jobs.save, worker.jobs.report_pdf, handlers with long loops (speed_runner).
"""

import logging
import threading
import time
from collections.abc import Callable
from types import TracebackType
from typing import TYPE_CHECKING

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Scan

if TYPE_CHECKING:
    import psutil

log = logging.getLogger("secflash.worker")
POLL_SECONDS = 2.0
KILL_GRACE_SECONDS = 5.0
STOPPING = ("cancelling", "cancelled")
ZAP_KINDS = ("zap_baseline", "zap_full")


class JobCancelled(BaseException):  # noqa: N818  # like asyncio.CancelledError
    """The job's scan was cancelled while it ran."""


_current: "CancelWatch | None" = None


def check() -> None:
    """Raise JobCancelled when the running job's scan was cancelled. Safe to call anywhere; does
    nothing outside a watched job."""
    if _current is not None and _current.cancelled.is_set():
        raise JobCancelled()


def kill_children(grace: float = KILL_GRACE_SECONDS) -> int:
    """Terminate every child process of this worker (and theirs), then kill what is left after
    `grace` seconds. Returns how many there were."""
    # Imported here: psutil is a worker-only package, and the api imports modules that import
    # this one (worker.jobs.speed), so a top-level import would crash the api container.
    import psutil

    try:
        procs = psutil.Process().children(recursive=True)
    except psutil.Error:
        return 0
    for p in procs:
        try:
            p.terminate()
        except psutil.Error:
            continue
    # Wait without reaping. psutil.wait_procs would waitpid() our direct children, and then the
    # handler's own subprocess.run() gets ECHILD and reports exit code 0: a killed tool would
    # read as one that finished cleanly. A dead child stays a zombie until its own caller reaps
    # it and sees the signal.
    deadline = time.monotonic() + grace
    alive = [p for p in procs if not _ended(p)]
    while alive and time.monotonic() < deadline:
        time.sleep(0.1)
        alive = [p for p in alive if not _ended(p)]
    for p in alive:
        try:
            p.kill()
        except psutil.Error:
            continue
    return len(procs)


def _ended(proc: "psutil.Process") -> bool:
    """True when the process has exited (gone, or a zombie waiting for its parent to reap it)."""
    import psutil

    try:
        return proc.status() == psutil.STATUS_ZOMBIE
    except psutil.Error:
        return True


def _stop_zap() -> None:
    from worker.jobs.zapcontrol import ZapControlError, stop_zap

    try:
        stop_zap()
    except ZapControlError as exc:
        log.warning("could not stop ZAP for a cancelled scan: %s", exc)


class CancelWatch:
    """Context manager around one job of a scan: watches for the scan being cancelled and stops
    the job's tools when it is. `make_session` opens a session of its own (the job's session
    belongs to the main thread). A job outside scans subclasses it with its own _asked (the
    report PDF, worker.jobs.report_pdf); scan_id is then the id of what it watches."""

    what = "scan"

    def __init__(
        self,
        make_session: Callable[[], Session],
        scan_id: int,
        kind: str,
        *,
        poll: float = POLL_SECONDS,
    ) -> None:
        self.make_session = make_session
        self.scan_id = scan_id
        self.kind = kind
        self.poll = poll
        self.cancelled = threading.Event()
        self._done = threading.Event()
        self._thread = threading.Thread(target=self._run, name="cancel-watch", daemon=True)

    def __enter__(self) -> "CancelWatch":
        global _current
        _current = self
        self._thread.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        global _current
        self._done.set()
        self._thread.join(timeout=self.poll + KILL_GRACE_SECONDS + 5)
        _current = None

    def _asked(self) -> bool:
        with self.make_session() as db:
            status = db.scalar(select(Scan.status).where(Scan.id == self.scan_id))
        return status is None or status in STOPPING

    def _run(self) -> None:
        while not self._done.wait(self.poll):
            if not self.cancelled.is_set():
                try:
                    if not self._asked():
                        continue
                except Exception as exc:  # a database blip: ask again next time  # noqa: BLE001
                    log.warning("cancel check failed: %s", exc)
                    continue
                self.cancelled.set()
                log.info("%s %s cancelled: stopping its %s job", self.what, self.scan_id, self.kind)
                if self.kind in ZAP_KINDS:
                    _stop_zap()
            # Until the job returns, stop every tool it starts (a handler may go on to the next).
            kill_children()
