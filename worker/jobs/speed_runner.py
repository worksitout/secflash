"""Runs a speed test's PageSpeed Insights calls side by side: up to CONCURRENCY at a time in a
thread pool (PSI does the work on Google's servers, so the box only waits). The threads only do
HTTP; the caller writes to the database on its own thread once every call is back (SQLAlchemy
sessions are not thread-safe). A 429 (Google's rate limit) is retried after a pause, a couple of
times. Each call's error is kept with the call; outcomes come back in the order the calls were
given, whatever order they finished in. A cancelled scan stops the waiting calls, and the job
raises JobCancelled without waiting for the ones in flight.

Uses: concurrent.futures, threading, httpx, worker.cancel, worker.jobs.http_errors.
Used by: worker.jobs.speed.
"""

import threading
from collections.abc import Callable, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import Any

import httpx

from worker import cancel
from worker.jobs.http_errors import http_error_text

CONCURRENCY = 10
# Pauses before each retry of a call Google answered with 429 (rate limited).
RETRY_429_SECONDS = (5.0, 15.0)
# How often the job's thread looks at the cancel flag while calls run.
POLL_SECONDS = 0.5


class PsiError(RuntimeError):
    """PageSpeed Insights answered with an error status."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"PageSpeed Insights {status}: {message}")
        self.status = status


@dataclass(frozen=True)
class Call:
    strategy: str
    page: str
    run: int  # 0 to RUNS-1


@dataclass(frozen=True)
class Outcome:
    call: Call
    result: dict[str, Any] | None
    error: str | None


def _one(call: Call, measure: Callable[[Call], dict[str, Any]], stop: threading.Event) -> Outcome:
    label = f"{call.page} ({call.strategy})"
    for attempt in range(len(RETRY_429_SECONDS) + 1):
        if stop.is_set():
            return Outcome(call, None, None)
        try:
            return Outcome(call, measure(call), None)
        except PsiError as exc:
            if exc.status != 429 or attempt == len(RETRY_429_SECONDS):
                return Outcome(call, None, f"{label}: {exc}")
            if stop.wait(RETRY_429_SECONDS[attempt]):  # True: cancelled while pausing
                return Outcome(call, None, None)
        except httpx.HTTPError as exc:
            return Outcome(call, None, f"{label}: {http_error_text(exc)}")
        except RuntimeError as exc:
            return Outcome(call, None, f"{label}: {exc}")
    return Outcome(call, None, None)  # not reached


def run_calls(
    calls: Sequence[Call],
    measure: Callable[[Call], dict[str, Any]],
    *,
    workers: int | None = None,
) -> list[Outcome]:
    """Every call's outcome, in the order of `calls`, at most `workers` (default CONCURRENCY) at
    a time. Raises JobCancelled when the scan is cancelled meanwhile; an unexpected error in
    `measure` is raised here too."""
    stop = threading.Event()
    size = max(1, workers or CONCURRENCY)
    pool = ThreadPoolExecutor(max_workers=size, thread_name_prefix="psi")
    futures: dict[Future[Outcome], int] = {
        pool.submit(_one, c, measure, stop): i for i, c in enumerate(calls)
    }
    out: list[Outcome | None] = [None] * len(calls)
    pending = set(futures)
    finished = False
    try:
        while pending:
            cancel.check()
            done, pending = wait(pending, timeout=POLL_SECONDS, return_when=FIRST_COMPLETED)
            for f in done:
                out[futures[f]] = f.result()
        cancel.check()
        finished = True
    finally:
        if not finished:
            stop.set()  # calls not started yet return at once; a 429 pause ends early
        # On a cancel or an error, don't wait for the calls in flight (each can take a minute).
        pool.shutdown(wait=finished, cancel_futures=True)
    return [o for o in out if o is not None]
