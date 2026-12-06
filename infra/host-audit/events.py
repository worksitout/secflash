"""host-audit's second look for the host watch: what happened since the last one. Where watch.py
says what the box looks like now, this reads on from where it stopped: new log lines (logwatch),
CPU used per process (procs), bytes sent and connections still open (traffic). It keeps nothing
itself: the caller hands back the "memory" of the last answer. The parts have the host watch's
shape, so the worker compares them the same way, and a section that can't be read says so under
its own name, keeps its memory and is never taken for a change.

Uses: logwatch, procs, traffic, watch (Unreadable, MAX_ITEMS). Used by: control.py, tests.
"""

import functools
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import logwatch
import procs
import traffic
from watch import MAX_ITEMS, Items, Unreadable

VERSION = 1  # raise when a part's items or the memory change shape: both then start again
DAY = 86_400
# While a section learns, what it sees becomes the baseline without a word: a daily backup and
# the connections that are always open have all shown up once after a day.
LEARN = DAY
LEARNING = ("cpu", "outbound")

Section = Callable[[dict[str, Any]], tuple[dict[str, Items], Any]]


def _one(name: str, read: Callable[[dict[str, Any]], tuple[Items, Any]]) -> Section:
    """A section with one part, named like the section."""

    def section(memory: dict[str, Any]) -> tuple[dict[str, Items], Any]:
        items, kept = read(memory)
        return {name: items}, kept

    return section


def collect(
    host: Path, proc: Path, memory: dict[str, Any], now: float | None = None
) -> dict[str, Any]:
    now = time.time() if now is None else now
    if memory.get("version") != VERSION:
        memory = {}
    since = float(memory.get("since") or now)
    seen = functools.cache(lambda: procs.scan(host, proc))
    sections: dict[str, Section] = {
        "logins": lambda m: logwatch.collect(host, m, now),
        "cpu": _one("cpu", lambda m: procs.cpu(seen(), m)),
        "sent": _one("sent", lambda m: traffic.sent(proc, seen().uptime, int(now // DAY), m)),
        "outbound": lambda m: traffic.outbound(proc, seen(), m),
    }
    parts: dict[str, Any] = {}
    kept: dict[str, Any] = {"version": VERSION, "since": since}
    for name, read in sections.items():
        before = memory.get(name) or {}
        try:
            found, kept[name] = read(before)
            if any(len(items) > MAX_ITEMS for items in found.values()):
                raise Unreadable("too many items")
        except Unreadable as exc:
            parts[name], kept[name] = {"ok": False, "why": str(exc)}, before
            continue
        except Exception as exc:  # noqa: BLE001 (one section failing must not hide the others)
            parts[name], kept[name] = {"ok": False, "why": type(exc).__name__}, before
            continue
        learning = name in LEARNING and now - since < LEARN
        for part, items in found.items():
            parts[part] = {"ok": True, "items": items, **({"learning": True} if learning else {})}
    return {"version": VERSION, "parts": parts, "memory": kept}
