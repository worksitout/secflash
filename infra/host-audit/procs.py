"""host-audit's look at processes, from /proc only: every process with its name, how much CPU it
has used and the container it runs in (told from its cgroup, named from Docker's files), and which
ones have pinned a core for PINNED_FOR seconds of looks in a row. Only the short name the kernel
keeps is read, never a command line or an environment: those hold secrets.

Why it stays quiet on a normal day: a process counts only when one look after another finds it at
PINNED percent of a core or more, so a build, a backup or an apt upgrade that ends inside
PINNED_FOR is never seen, and one made of many short processes never adds up.

Uses: containers, hostfiles, watch (Unreadable). Used by: events.py, traffic.py, tests.
"""

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import containers
from hostfiles import read
from watch import Items, Unreadable

PINNED = 90  # percent of one core, averaged between two looks
PINNED_FOR = 900  # seconds: three looks in a row at the default timing
MIN_SPAN = 60  # a shorter stretch isn't a measurement
CARRY = 1.0  # CPU seconds a process must have used to be remembered between looks
KTHREAD = 0x00200000  # the kernel's own threads: never a miner
MAX_NAME = 32
HOST = "the host"
HZ = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
_CONTAINER = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class Proc:
    pid: int
    name: str
    started: float  # seconds after the box started
    used: float  # CPU seconds so far, all its threads
    place: str  # "the host", "the container app" or "a container (1a2b3c4d5e6f)"

    @property
    def where(self) -> str:
        return f"{'on' if self.place == HOST else 'in'} {self.place}"


@dataclass(frozen=True)
class Scan:
    uptime: float  # seconds since the box started
    procs: list[Proc]


def _place(cgroup: str, names: dict[str, str]) -> str:
    found = _CONTAINER.search(cgroup)
    if not found:
        return HOST
    name = names.get(found[0])
    return f"the container {name}" if name else f"a container ({found[0][:12]})"


def _proc(proc: Path, pid: int, names: dict[str, str]) -> Proc | None:
    # "12 (name with ) and spaces) S 1 ...": the name ends at the last bracket.
    head, _, tail = read(proc / str(pid) / "stat", 4096).rpartition(")")
    fields = tail.split()
    try:
        flags, ticks, started = int(fields[6]), int(fields[11]) + int(fields[12]), int(fields[19])
    except (IndexError, ValueError):
        return None  # it ended while we looked
    if flags & KTHREAD:
        return None
    name = "".join(c if c.isprintable() else "?" for c in head.partition("(")[2])[:MAX_NAME]
    place = _place(read(proc / str(pid) / "cgroup", 4096), names)
    return Proc(pid, name or "?", started / HZ, ticks / HZ, place)


def scan(host: Path, proc: Path) -> Scan:
    uptime = read(proc / "uptime", 64).split()
    try:
        pids = sorted(int(name) for name in os.listdir(proc) if name.isdigit())
    except OSError as exc:
        raise Unreadable(f"proc: {type(exc).__name__}") from exc
    if not uptime or not pids:
        raise Unreadable("proc: missing or empty")
    names = containers.names(host)
    found = (_proc(proc, pid, names) for pid in pids)
    return Scan(float(uptime[0]), [p for p in found if p is not None])


def _id(p: Proc) -> str:
    return f"{p.pid}@{p.started}"  # a pid is used again; a pid with its start isn't


def cpu(seen: Scan, memory: dict[str, Any]) -> tuple[Items, dict[str, Any]]:
    """(what has pinned a core for PINNED_FOR, what to hand back at the next look). Processes
    with the same name in the same place are one thing, so a restart doesn't start the count
    again."""
    used = {_id(p): p.used for p in seen.procs if p.used >= CARRY}
    last = memory.get("uptime")
    span = seen.uptime - last if isinstance(last, int | float) else -1.0
    if span < 0:  # the first look, or the box restarted
        return {}, {"uptime": seen.uptime, "used": used, "pinned": {}}
    if span < MIN_SPAN:
        return {}, memory
    before, streaks = memory.get("used") or {}, memory.get("pinned") or {}
    busiest: dict[str, tuple[float, Proc]] = {}
    for p in seen.procs:
        window = min(span, seen.uptime - p.started)
        if window < MIN_SPAN:
            continue
        share = 100 * (p.used - before.get(_id(p), 0.0)) / window
        key = f"{p.name} {p.where}"
        if share >= PINNED and share > busiest.get(key, (0.0, p))[0]:
            busiest[key] = (share, p)
    pinned = {key: streaks.get(key, 0) + span for key in busiest}
    items = {
        key: {"name": p.name, "where": p.where, "cpu": round(share), "minutes": int(for_ // 60)}
        for key, (share, p) in busiest.items()
        if (for_ := pinned[key]) >= PINNED_FOR
    }
    return items, {"uptime": seen.uptime, "used": used, "pinned": pinned}
