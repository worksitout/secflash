"""host-audit's inventory: what the host is doing right now and what is on it, from read-only file
reads under /host and /proc (pid: host, so /proc/1 is the host's). No command runs.

- health: memory, swap, load, pressure, out-of-memory kills, disks, memory per container. Fast
  enough for the worker to ask every few minutes.
- listeners: the host's listening TCP sockets, from /proc/1/net (sockets: every TCP socket of
  one network, for the host watch's outbound connections).
- kernel: the running kernel against the newest one in /boot (/run/reboot-required can't be read,
  the service hides the host's /run on purpose).
- package_files: the files Trivy needs to list the host's packages; the worker runs Trivy.
Uses: containers, accounts, hostfiles, posture (os_release).
Used by: control.py, watch.py, traffic.py, tests.
"""

import ipaddress
import re
import shutil
from pathlib import Path
from typing import Any

import accounts
import containers
import posture
from hostfiles import read

REAL_FS = {"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs"}
MAX_DISKS = 12
MAX_PACKAGE_FILE = 16_000_000
PACKAGE_FILES = ("etc/os-release", "etc/lsb-release", "etc/debian_version")
DPKG_STATUS = "var/lib/dpkg/status"
KB_PER_MB = 1024
GB = 1024**3
MB = 1024**2
LISTEN, ESTABLISHED = "0A", "01"  # socket states in /proc/<pid>/net/tcp


def _meminfo(proc: Path) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in read(proc / "meminfo").splitlines():
        m = re.match(r"(\w+):\s+(\d+) kB", line)
        if m:
            out[m.group(1)] = int(m.group(2))
    return out


def _memory(info: dict[str, int]) -> dict[str, int] | None:
    total, available = info.get("MemTotal"), info.get("MemAvailable")
    if not total or available is None:
        return None
    return {
        "total_mb": total // KB_PER_MB,
        "available_mb": available // KB_PER_MB,
        "used_pct": round(100 * (total - available) / total),
    }


def _swap(info: dict[str, int]) -> dict[str, int] | None:
    total, free = info.get("SwapTotal"), info.get("SwapFree")
    if total is None or free is None:
        return None
    used = round(100 * (total - free) / total) if total else 0
    return {"total_mb": total // KB_PER_MB, "used_pct": used}


def _load(proc: Path) -> dict[str, Any] | None:
    parts = read(proc / "loadavg").split()
    if len(parts) < 3:
        return None
    cpus = len(re.findall(r"^cpu\d+ ", read(proc / "stat"), re.M))
    return {
        "one": float(parts[0]),
        "five": float(parts[1]),
        "fifteen": float(parts[2]),
        "cpus": cpus,
    }


def _pressure(proc: Path) -> dict[str, float]:
    out: dict[str, float] = {}
    for name in ("memory", "cpu", "io"):
        m = re.search(r"^some avg10=([\d.]+)", read(proc / "pressure" / name), re.M)
        if m:
            out[name] = float(m.group(1))
    return out


def _oom_kills(proc: Path) -> int | None:
    m = re.search(r"^oom_kill (\d+)", read(proc / "vmstat"), re.M)
    return int(m.group(1)) if m else None


def _uptime(proc: Path) -> int | None:
    parts = read(proc / "uptime").split()
    return int(float(parts[0])) if parts else None


def _disks(host: Path, proc: Path) -> list[dict[str, Any]]:
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for line in read(proc / "1/mounts").splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[2] not in REAL_FS or parts[0] in seen:
            continue
        mount = parts[1].replace("\\040", " ")
        try:
            use = shutil.disk_usage(host / mount.lstrip("/"))
        except OSError:
            continue
        seen.add(parts[0])
        out.append(
            {
                "mount": mount,
                "total_gb": round(use.total / GB, 1),
                "used_pct": round(100 * use.used / use.total) if use.total else 0,
            }
        )
    return sorted(out, key=lambda d: d["mount"])[:MAX_DISKS]


def _container_memory(host: Path) -> list[dict[str, Any]]:
    """Memory per running container, from the two cgroup layouts Docker uses."""
    root = host / "sys/fs/cgroup"
    found: dict[str, int] = {}
    for pattern in ("system.slice/docker-*.scope/memory.current", "docker/*/memory.current"):
        for path in root.glob(pattern):
            cid = path.parent.name.removeprefix("docker-").removesuffix(".scope")
            text = read(path).strip()
            if text.isdigit():
                found[cid] = int(text)
    named = containers.names(host) if found else {}
    rows = [
        {"name": named.get(cid, cid[:12]), "memory_mb": used // MB} for cid, used in found.items()
    ]
    return sorted(rows, key=lambda r: -r["memory_mb"])


def health(host: Path, proc: Path) -> dict[str, Any]:
    info = _meminfo(proc)
    return {
        "memory": _memory(info),
        "swap": _swap(info),
        "load": _load(proc),
        "pressure": _pressure(proc),
        "oom_kills": _oom_kills(proc),
        "uptime_seconds": _uptime(proc),
        "disks": _disks(host, proc),
        "containers": _container_memory(host),
    }


def _v4(hexed: str) -> str:
    return str(ipaddress.IPv4Address(bytes.fromhex(hexed)[::-1]))


def _v6(hexed: str) -> str:
    raw = b"".join(bytes.fromhex(hexed[i : i + 8])[::-1] for i in range(0, 32, 8))
    return str(ipaddress.IPv6Address(raw))


def _scope(address: str) -> str:
    ip = ipaddress.ip_address(address)
    if ip.is_loopback:
        return "local"
    return "public" if ip.is_unspecified or ip.is_global else "private"


def sockets(proc: Path, pid: int = 1) -> list[tuple[str, int, str, int, str]]:
    """The TCP sockets of the network pid lives in (1 is the host's): local address and port,
    remote address and port, and the state as /proc writes it."""
    out: list[tuple[str, int, str, int, str]] = []
    for name, decode in (("tcp", _v4), ("tcp6", _v6)):
        for line in read(proc / str(pid) / "net" / name).splitlines()[1:]:
            parts = line.split()
            if len(parts) < 4:
                continue
            local, _, local_port = parts[1].partition(":")
            remote, _, remote_port = parts[2].partition(":")
            try:
                row = (decode(local), int(local_port, 16), decode(remote), int(remote_port, 16))
            except ValueError:
                continue
            out.append((*row, parts[3]))
    return out


def listeners(proc: Path) -> list[dict[str, Any]]:
    seen = {(local, port) for local, port, _, _, state in sockets(proc) if state == LISTEN}
    rows = sorted(seen, key=lambda row: (row[1], row[0]))
    return [{"address": a, "port": p, "scope": _scope(a)} for a, p in rows]


def _version(name: str) -> list[int]:
    return [int(n) for n in re.findall(r"\d+", name)]


def kernel(host: Path, proc: Path) -> dict[str, Any]:
    running = read(proc / "sys/kernel/osrelease").strip()
    try:
        names = [p.name.removeprefix("vmlinuz-") for p in (host / "boot").glob("vmlinuz-*")]
    except OSError:
        names = []
    if not running or not names:
        return {"running": running, "newest": "", "reboot_needed": None}
    newest = max(names, key=_version)
    return {
        "running": running,
        "newest": newest,
        "reboot_needed": _version(newest) > _version(running),
    }


def package_files(host: Path) -> dict[str, Any]:
    status = read(host / DPKG_STATUS, MAX_PACKAGE_FILE)
    if not status:
        return {"supported": False, "files": {}}
    files = {rel: read(host / rel) for rel in PACKAGE_FILES if (host / rel).exists()}
    return {"supported": True, "files": {**files, DPKG_STATUS: status}}


def collect(host: Path, proc: Path) -> dict[str, Any]:
    """Everything an audit wants. One part failing leaves an "error" in its place."""
    parts = {
        "health": lambda: health(host, proc),
        "listeners": lambda: listeners(proc),
        "kernel": lambda: kernel(host, proc),
        "os": lambda: posture.os_release(host),
        "containers": lambda: containers.collect(host),
        "accounts": lambda: accounts.collect(host),
    }
    out: dict[str, Any] = {"hostname": read(host / "etc/hostname", 256).strip()}
    for name, fn in parts.items():
        try:
            out[name] = fn()
        except Exception as exc:  # noqa: BLE001 (one part failing must not hide the others)
            out[name] = {"error": type(exc).__name__}
    return out
