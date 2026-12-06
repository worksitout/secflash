"""Shared helpers for the tests of host-audit's events look: sshd lines as auth.log has them, wtmp
and btmp records, and a fake /proc with processes, their cgroups, network counters and open
connections, plus host-audit's modules loaded the way its container runs them.

Uses: infra/host-audit (events.py and what it imports), tests.host_watch_helpers.
Used by: tests/test_log_read.py, test_log_watch_read.py, test_host_activity.py, test_event_watch.py.
"""

import importlib
import ipaddress
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tests.host_watch_helpers import AUDIT, TCP_HEADER, write

AUTH = "var/log/auth.log"
WTMP, BTMP = "var/log/wtmp", "var/log/btmp"
T0 = datetime(2026, 11, 10, 12, tzinfo=UTC)
ATTACKER, OFFICE, HOME = "203.0.113.50", "198.51.100.7", "192.0.2.10"
# A password typed into the user name box: the thing that must never be stored.
TYPED = "hunter2-typed-by-mistake"
APP_ID = "ab" * 32  # a container's id, as it shows in a cgroup path
KTHREAD = 0x00200000
DEV_HEADER = (
    "Inter-|   Receive                                                |  Transmit\n"
    " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs\n"
)


def load(name: str) -> Any:
    """One of host-audit's modules, with its folder on the path for its own imports. events is
    loaded first, so every module shares the one `watch` it imported."""
    if str(AUDIT) not in sys.path:
        sys.path.insert(0, str(AUDIT))
    importlib.import_module("events")
    return importlib.import_module(name)


def put(root: Path, rel: str, data: bytes) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def add(root: Path, rel: str, data: bytes) -> None:
    with (root / rel).open("ab") as fh:
        fh.write(data)


def sshd(when: datetime, said: str) -> bytes:
    """One auth.log line the way rsyslog writes it by default: no year, the box's own time."""
    return f"{when:%b %d %H:%M:%S} box sshd[4242]: {said}\n".encode()


def failed(when: datetime, address: str, user: str = "root", port: int = 40000) -> bytes:
    return sshd(when, f"Failed password for {user} from {address} port {port} ssh2")


def accepted(when: datetime, address: str, user: str = "alice", how: str = "publickey") -> bytes:
    return sshd(when, f"Accepted {how} for {user} from {address} port 50000 ssh2")


def burst(when: datetime, address: str, count: int, user: str = "root") -> bytes:
    """`count` failed logins from one address, a second apart, each its own connection."""
    lines = (
        failed(when.replace(second=i % 60, minute=when.minute + i // 60), address, user, 40000 + i)
        for i in range(count)
    )
    return b"".join(lines)


def utmp(layout: Any, when: datetime, address: str, user: str, kind: int = 7) -> bytes:
    """One wtmp or btmp record in the given layout (logins.UTMP or logins.UTMP_WIDE)."""
    raw = ipaddress.ip_address(address).packed.ljust(16, b"\0")
    fields = (kind, 4242, b"pts/0", b"ts/0", user.encode(), address.encode(), 0, 0, 0)
    return bytes(layout.pack(*fields, int(when.timestamp()), 0, raw))


def stat(pid: int, name: str, used: float, started: float, hz: int, flags: int = 0) -> str:
    """/proc/<pid>/stat: `used` CPU seconds so far, `started` seconds after the box started."""
    ticks, start = int(used * hz), int(started * hz)
    return f"{pid} ({name}) S 1 {pid} {pid} 0 -1 {flags} 0 0 0 0 {ticks} 0 0 0 20 0 1 0 {start} 0\n"


def process(
    proc: Path, pid: int, name: str, used: float, started: float = 10.0, container: str = ""
) -> None:
    hz = load("procs").HZ
    write(proc, f"{pid}/stat", stat(pid, name, used, started, hz))
    scope = f"/system.slice/docker-{container}.scope" if container else "/init.scope"
    write(proc, f"{pid}/cgroup", f"0::{scope}\n")
    write(proc, f"{pid}/cmdline", f"{name}\0--password\0{TYPED}\0")  # must never be read


def container(host: Path, cid: str, name: str) -> None:
    config = json.dumps({"Name": f"/{name}", "Config": {"Env": [f"SECRET={TYPED}"]}})
    write(host, f"var/lib/docker/containers/{cid}/config.v2.json", config)


def connection(local_port: int, remote: str, remote_port: int) -> str:
    """One established line of /proc/<pid>/net/tcp, from this box to `remote`."""
    hexed = ipaddress.IPv4Address(remote).packed[::-1].hex().upper()
    return (
        f"   1: 0A00000A:{local_port:04X} {hexed}:{remote_port:04X} 01 "
        "00000000:00000000 00:00000000\n"
    )


def sockets(proc: Path, pid: int, *lines: str) -> None:
    write(proc, f"{pid}/net/tcp", TCP_HEADER + "".join(lines))


def net_dev(proc: Path, **sent: int) -> None:
    """/proc/1/net/dev with bytes sent per card (eth0=...)."""
    rows = "".join(f"{name:>6}: 1 1 0 0 0 0 0 0 {n} 1 0 0 0 0 0 0\n" for name, n in sent.items())
    write(proc, "1/net/dev", DEV_HEADER + rows)
