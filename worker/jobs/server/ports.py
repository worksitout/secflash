"""The wider outside port check: about 1,100 common ports by plain TCP connect, against the short
risky list in outside.py. Says what's open that wasn't expected, what's new since the last audit,
whether the SSH host key changed, and which ports answer on IPv6 but not IPv4 (a firewall set up
for one address family only). Nothing is sent over a connection and nothing logs in.

IPv6 needs a route from this box: when there is none the check says it couldn't test, it never
reads as "fine". All addresses go through the SSRF guard.
Uses: core.targets, core.findings, socket, worker.jobs.server.outside (AuditResult, RISKY_PORTS).
Used by: worker.jobs.server.audit, tests/test_server_ports.py.
"""

import errno
import socket
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from core.findings import Category, FindingIn, Severity
from core.targets import TargetBlocked, TargetUnresolvable, resolve_checked
from worker.jobs.server.outside import RISKY_PORTS, AuditResult

SCAN_TIMEOUT = 1.5
SCAN_WORKERS = 64
EXPECTED = {80, 443}
NO_ROUTE = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT}
# Well-known services above the first 1024 ports.
MORE_PORTS = (
    1080, 1194, 1433, 1434, 1521, 1723, 1883, 2049, 2082, 2083, 2086, 2087, 2181, 2222, 2375,
    2376, 2379, 2380, 3000, 3001, 3128, 3306, 3389, 3690, 4000, 4040, 4200, 4369, 4443, 4444,
    4848, 5000, 5001, 5005, 5044, 5060, 5173, 5222, 5353, 5432, 5433, 5555, 5601, 5672, 5678,
    5800, 5900, 5901, 5984, 5985, 5986, 6000, 6080, 6379, 6443, 6660, 6667, 7000, 7001, 7070,
    7474, 7687, 8000, 8001, 8008, 8009, 8010, 8042, 8069, 8080, 8081, 8082, 8083, 8086, 8088,
    8090, 8091, 8096, 8123, 8181, 8200, 8222, 8280, 8443, 8500, 8530, 8531, 8728, 8761, 8834,
    8880, 8888, 8983, 9000, 9001, 9042, 9080, 9090, 9091, 9092, 9093, 9100, 9200, 9300, 9418,
    9443, 9600, 9999, 10000, 10250, 10255, 11211, 11434, 15672, 16379, 25565, 27017, 27018,
    28017, 32400, 50000, 50070, 51820,
)  # fmt: skip
COMMON_PORTS = tuple(sorted({*range(1, 1025), *MORE_PORTS, *RISKY_PORTS}))


def _answers(addr: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((addr, port), timeout=timeout):
            return True
    except OSError:
        return False


def scan(addr: str, ports: Iterable[int], *, timeout: float = SCAN_TIMEOUT) -> list[int]:
    """The ports that accept a connection, sorted. addr must already be SSRF-checked."""
    wanted = list(ports)
    if not wanted:
        return []
    with ThreadPoolExecutor(max_workers=SCAN_WORKERS) as pool:
        hits = pool.map(lambda p: (p, _answers(addr, p, timeout)), wanted)
    return sorted(p for p, ok in hits if ok)


def check_open_ports(
    result: AuditResult,
    host: str,
    ssh_port: int,
    *,
    previous: dict[str, Any],
    scan_ports: Iterable[int] = COMMON_PORTS,
) -> None:
    addr = result.data.get("address")
    if not addr:
        return
    found = scan(str(addr), scan_ports)
    result.data["open_ports"] = found
    known = previous.get("open_ports")
    new = sorted(set(found) - set(known)) if isinstance(known, list) else []
    result.data["new_ports"] = new
    skip = EXPECTED | {ssh_port} | set(result.data.get("risky_open_ports") or [])
    for port in found:
        if port in skip:
            continue
        is_new = port in new
        result.findings.append(
            FindingIn(
                check_id=f"server.port_unexpected.{port}",
                category=Category.security,
                severity=Severity.medium if is_new else Severity.info,
                title=(
                    f"Port {port} opened since the last audit"
                    if is_new
                    else f"Port {port} is open to the internet"
                ),
                location=f"{host}:{port}",
                summary=f"Port {port} accepts connections from outside. Make sure you know what "
                "it is.",
                evidence={"port": port, "new": is_new},
                fix=f"If it shouldn't be public, close port {port} in the firewall or bind the "
                "service to 127.0.0.1.",
            )
        )


def check_host_key(result: AuditResult, host: str, ssh_port: int, previous: dict[str, Any]) -> None:
    """A host key that changed: a reinstall, or someone answering in the server's place."""
    now, before = result.data.get("ssh_host_keys"), previous.get("ssh_host_keys")
    if not isinstance(now, dict) or not isinstance(before, dict):
        return
    changed = sorted(k for k, v in now.items() if k in before and before[k] != v)
    if changed:
        result.findings.append(
            FindingIn(
                check_id="server.ssh_hostkey_changed",
                category=Category.security,
                severity=Severity.medium,
                title="The server's SSH host key changed",
                location=f"{host}:{ssh_port}",
                summary="A reinstall changes it. If you didn't reinstall, something else may be "
                "answering at this address.",
                evidence={"types": changed},
                fix="Compare with ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub on the box. "
                "If you reinstalled, nothing to do: the next audit takes the new key as normal.",
            )
        )


def can_reach_ipv6(addr: str) -> bool:
    """Whether this box has a route to the address: "refused" and timeouts still mean a route."""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            s.settimeout(SCAN_TIMEOUT)
            code = s.connect_ex((addr, 443))
    except OSError:
        return False
    return code not in NO_ROUTE


def check_ipv6(
    result: AuditResult,
    host: str,
    ssh_port: int,
    *,
    scan_ports: Iterable[int] = COMMON_PORTS,
) -> None:
    v4_open = result.data.get("open_ports")
    if not isinstance(v4_open, list):
        return
    try:
        addrs = resolve_checked(host, ssh_port)
    except (TargetBlocked, TargetUnresolvable) as exc:
        result.data["ipv6"] = {"checked": False, "reason": str(exc)[:200]}
        return
    addr = next((a for a in addrs if ":" in a), None)
    if addr is None:
        result.data["ipv6"] = {"checked": False, "reason": "This server has no IPv6 address."}
        return
    if not can_reach_ipv6(addr):
        result.data["ipv6"] = {
            "checked": False,
            "reason": "SecFlash's own network can't reach IPv6, so this couldn't be tested.",
        }
        return
    only = sorted(set(scan(addr, scan_ports)) - set(v4_open))
    result.data["ipv6"] = {"checked": True, "address": addr, "only_ipv6": only}
    for port in only:
        result.findings.append(
            FindingIn(
                check_id=f"server.port_ipv6_only.{port}",
                category=Category.security,
                severity=Severity.medium,
                title=f"Port {port} is open on IPv6 but not on IPv4",
                location=f"[{addr}]:{port}",
                summary="Firewalls are often set for IPv4 only, so this port may be open by "
                "mistake.",
                evidence={"port": port, "address": addr},
                fix="Add the same rule for IPv6 (ufw: IPV6=yes in /etc/default/ufw; a cloud "
                "firewall has separate IPv6 rules).",
            )
        )
