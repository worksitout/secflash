"""host-audit's look at what leaves the box, from /proc only: how many bytes its network cards
sent since the last look, against the busiest it has been in the last DAYS days, and outbound TCP
connections that stay open, on the host and in each container. Only counters, addresses and ports
are read: never what was sent.

Why it stays quiet on a normal day:
- Bytes sent: only SPIKE times the highest rate of the last DAYS days counts, and only when at
  least FLOOR bytes left in one look. A nightly or weekly backup is in those days; nothing is
  said before MIN_DAYS days are known.
- Connections: only one that has been open for LONG, to a public address, counts. Web calls,
  package downloads, image pulls and most of SecFlash's own scans end sooner. Addresses are
  compared by network, because big services answer from a neighbouring address every time.
UDP isn't seen: /proc has no connections for it.

Uses: inventory (sockets), procs (Scan), watch (Unreadable). Used by: events.py, tests.
"""

import ipaddress
from pathlib import Path
from typing import Any

import inventory
import procs
from hostfiles import read
from watch import Items, Unreadable

MB = 1024**2
SPIKE = 3
FLOOR = 500 * MB
DAYS = 14
MIN_DAYS = 3
# Not the box's own cards: traffic here goes out through a real card too, or never leaves.
VIRTUAL = (
    *("lo", "veth", "docker", "br-", "virbr", "cni", "flannel", "cali"),
    *("tun", "tap", "wg", "tailscale"),
)
LONG = 1800  # seconds
MAX_OPEN = 2000  # connections remembered between looks
SSH_PORT = 22
NETWORK = {4: 24, 6: 48}  # how much of an address names the network it is in


def _sent_bytes(proc: Path) -> int:
    """Bytes sent by the host's own network cards since it started."""
    total, found = 0, False
    for line in read(proc / "1/net/dev").splitlines():
        name, colon, numbers = line.partition(":")
        fields = numbers.split()
        if not colon or len(fields) < 9 or name.strip().startswith(VIRTUAL):
            continue
        total, found = total + int(fields[8]), True  # the ninth number is bytes sent
    if not found:
        raise Unreadable("net/dev: missing or empty")
    return total


def sent(proc: Path, uptime: float, day: int, memory: dict[str, Any]) -> tuple[Items, Any]:
    """(a spike in bytes sent, what to hand back at the next look). `day` is today's number."""
    total = _sent_bytes(proc)
    peaks = {d: rate for d, rate in (memory.get("peaks") or {}).items() if day - int(d) < DAYS}
    fresh = {"total": total, "uptime": uptime, "peaks": peaks}
    if "total" not in memory or uptime < memory["uptime"] or total < memory["total"]:
        return {}, fresh  # the first look, or the box or a card restarted
    span, left = uptime - memory["uptime"], total - memory["total"]
    if span < procs.MIN_SPAN:
        return {}, memory
    rate, usual = left / span, max(peaks.values(), default=0.0)
    items: Items = {}
    known = len([d for d in peaks if int(d) != day])
    if known >= MIN_DAYS and left >= FLOOR and rate > SPIKE * usual:
        facts = {"mb": left // MB, "minutes": round(span / 60), "days": DAYS}
        items["sent"] = {**facts, "usual_mb": round(usual * span) // MB}
    peaks[str(day)] = max(rate, peaks.get(str(day), 0.0))
    return items, fresh


def _network(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    return str(ipaddress.ip_network(f"{ip}/{NETWORK[ip.version]}", strict=False))


def _open(proc: Path, seen: procs.Scan) -> dict[str, tuple[str, str, int]]:
    """Outbound connections to public addresses: "local>remote" -> (where, address, port). The
    host's network is read at process 1 and each container's at its first process."""
    roots = {procs.HOST: 1}
    for p in seen.procs:
        roots.setdefault(p.place, p.pid)
    out: dict[str, tuple[str, str, int]] = {}
    for place, pid in roots.items():
        rows = inventory.sockets(proc, pid)
        listening = {port for _, port, _, _, state in rows if state == inventory.LISTEN}
        for local, port, remote, remote_port, state in rows:
            if state != inventory.ESTABLISHED or port in listening:
                continue  # not open, or someone connected to us
            ip = ipaddress.ip_address(remote)
            ip = getattr(ip, "ipv4_mapped", None) or ip
            if ip.is_global:
                # A container on the host's network shows the host's connections: once is enough.
                out.setdefault(f"{local}:{port}>{ip}:{remote_port}", (place, str(ip), remote_port))
    return out


def outbound(
    proc: Path, seen: procs.Scan, memory: dict[str, Any]
) -> tuple[dict[str, Items], dict[str, Any]]:
    """(connections open for LONG, SSH ones apart; what to hand back at the next look)."""
    known = memory.get("open") or {}
    since: dict[str, float] = {}
    parts: dict[str, Items] = {"outbound": {}, "outbound_ssh": {}}
    for link, (place, address, port) in _open(proc, seen).items():
        first = known.get(link, seen.uptime)
        since[link] = first = min(first, seen.uptime)  # the box restarted: start again
        if seen.uptime - first < LONG:
            continue
        key = f"{_network(ipaddress.ip_address(address))} port {port} from {place}"
        facts = {"address": address, "port": port, "place": place}
        part = "outbound_ssh" if port == SSH_PORT else "outbound"
        parts[part][key] = {**facts, "minutes": int((seen.uptime - first) // 60)}
    oldest = sorted(since.items(), key=lambda row: row[1])[:MAX_OPEN]
    return parts, {"open": dict(oldest)}
