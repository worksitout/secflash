"""Reads the body of an answer from a scanned site with two caps: its size and the wall-clock time.
httpx's timeout only counts the silence between two chunks, so an answer that keeps sending a
little (a live update stream with a heartbeat every few seconds) would otherwise be read forever
and stall the check that asked. A Server-Sent Events stream isn't read at all: it never ends.
Uses: httpx. Used by: worker.jobs (guarded_browser, visit_block, uptime, drift.read,
access.guard, access.replay).
"""

import time
from collections.abc import Iterator

import httpx

MAX_SECONDS = 25.0
NEVER_ENDS = ("text/event-stream",)


def never_ends(r: httpx.Response) -> bool:
    """A live stream: the server keeps it open on purpose, so there is no end to wait for."""
    return r.headers.get("content-type", "").split(";", 1)[0].strip().lower() in NEVER_ENDS


def chunks(r: httpx.Response, max_seconds: float = MAX_SECONDS) -> Iterator[bytes]:
    """The body's chunks until it ends or max_seconds have passed (nothing for a live stream).
    A chunk can still take one read timeout to arrive, so the real bound is a little longer."""
    if never_ends(r):
        return
    deadline = time.monotonic() + max_seconds
    for chunk in r.iter_bytes():
        yield chunk
        if time.monotonic() >= deadline:
            return


def read_capped(r: httpx.Response, max_bytes: int, max_seconds: float = MAX_SECONDS) -> bytes:
    """At most max_bytes of the body, read for at most about max_seconds."""
    body = bytearray()
    for chunk in chunks(r, max_seconds):
        body += chunk
        if len(body) >= max_bytes:
            break
    return bytes(body[:max_bytes])
