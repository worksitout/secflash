"""Turns host-audit's inventory into server findings: reboot needed, end of life, full disks and low
memory (and, for the health check's alert only, a busy processor), how containers are set up,
which ports are really reachable (what listens inside against what answers from outside), and
accounts and SSH keys. Facts come from file reads only.

A part host-audit couldn't read is listed in inventory_errors, never treated as clean.
Uses: core.findings, core.os_eol, worker.jobs.server.container_checks.
Used by: worker.jobs.server.audit, worker.jobs.server.health.
"""

import ipaddress
from collections.abc import Iterable
from datetime import date, timedelta
from typing import Any

from core.findings import Category, FindingIn, Severity
from core.os_eol import end_of_life
from worker.jobs.server.container_checks import container_findings

DISK_MEDIUM = 90
DISK_CRITICAL = 95
MEMORY_MEDIUM = 90
CPU_MEDIUM = 90
# How the CPU load finding's title starts; the health alert puts the server's name after "on".
CPU_TITLE = "CPU load at "
EOL_WARNING = timedelta(days=180)
EXPECTED_PORTS = {80, 443}
OS_NAMES = {"ubuntu": "Ubuntu", "debian": "Debian"}


def _finding(
    check_id: str,
    severity: Severity,
    title: str,
    location: str,
    summary: str,
    fix: str,
    evidence: dict[str, Any] | None = None,
) -> FindingIn:
    return FindingIn(
        check_id=check_id,
        category=Category.security,
        severity=severity,
        title=title,
        location=location,
        summary=summary,
        evidence=evidence or {},
        fix=fix,
    )


def health_findings(
    health: dict[str, Any],
    host: str,
    *,
    disk_pct: int = DISK_MEDIUM,
    memory_pct: int = MEMORY_MEDIUM,
) -> list[FindingIn]:
    """Full disks and low memory: also what the five-minute health check alerts on. disk_pct and
    memory_pct are the numbers set on the Alerts page (a disk is critical at DISK_CRITICAL)."""
    out: list[FindingIn] = []
    for disk in health.get("disks") or []:
        used, mount = int(disk["used_pct"]), str(disk["mount"])
        if used < disk_pct:
            continue
        out.append(
            _finding(
                f"server.disk_full.{mount}",
                Severity.critical if used >= DISK_CRITICAL else Severity.medium,
                f"Disk {mount} is {used}% full",
                f"{host}:{mount}",
                "A full disk stops the database and every app on the box from writing.",
                "Clear old Docker data with docker system prune and rotate logs, or make the "
                "disk bigger.",
                {"used_pct": used, "total_gb": disk.get("total_gb")},
            )
        )
    memory = health.get("memory") or {}
    if int(memory.get("used_pct") or 0) >= memory_pct:
        out.append(
            _finding(
                "server.memory_low",
                Severity.medium,
                f"Memory is {memory['used_pct']}% used",
                host,
                "When memory runs out the kernel kills processes to free it.",
                "Find the biggest container under Machine health, cap it, or add memory.",
                {"memory": memory},
            )
        )
    return out


def cpu_finding(health: dict[str, Any], host: str, cpu_pct: int = CPU_MEDIUM) -> FindingIn | None:
    """The processor has been busy for a while: the 15-minute load average (work running or
    waiting, averaged by the kernel) is at cpu_pct of the processor count or more. A short spike
    barely moves that average. Only the health check alerts on it; an audit makes no issue of it,
    since the audit's own tools load the box while it reads."""
    load = health.get("load") or {}
    cpus = int(load.get("cpus") or 0)
    if cpus < 1 or "fifteen" not in load:
        return None
    used = round(100 * float(load["fifteen"]) / cpus)
    if used < cpu_pct:
        return None
    return _finding(
        "server.cpu_busy",
        Severity.medium,
        f"{CPU_TITLE}{used}% for 15 minutes",
        host,
        f"The 15-minute load average is {load['fifteen']} on {cpus} "
        f"processor{'s' if cpus != 1 else ''}. Over 100% means work is waiting its turn.",
        "See which process uses it with top, or under Machine health; cap it or add processors.",
        {"load": load},
    )


def _kernel_findings(kernel: dict[str, Any], host: str) -> list[FindingIn]:
    if kernel.get("reboot_needed") is not True:
        return []
    running, newest = kernel.get("running"), kernel.get("newest")
    return [
        _finding(
            "server.reboot_needed",
            Severity.medium,
            "The server needs a reboot",
            host,
            f"It runs kernel {running}, but {newest} is installed. Security fixes in the new "
            "kernel don't apply until a reboot.",
            "Reboot when it suits you: sudo reboot",
            {"running": running, "newest": newest},
        )
    ]


def _os_findings(
    os_info: dict[str, Any], host: str, today: date
) -> tuple[list[FindingIn], dict[str, Any]]:
    os_id, version = str(os_info.get("id", "")), str(os_info.get("version_id", ""))
    ends = end_of_life(os_id, version)
    data = {**os_info, "end_of_life": ends.isoformat() if ends else None}
    if ends is None or ends - today > EOL_WARNING:
        return [], data
    name = f"{OS_NAMES.get(os_id, os_id)} {version}"
    past = ends < today
    title = (
        f"{name} stopped getting security updates on {ends}"
        if past
        else (f"{name} stops getting security updates on {ends}")
    )
    return [
        _finding(
            "server.os_eol",
            Severity.critical if past else Severity.medium,
            title,
            host,
            "After this date new security holes in the system stay unpatched.",
            "Upgrade to a supported release, or move the apps to a new server.",
            {"os": name, "end_of_life": ends.isoformat()},
        )
    ], data


def _bound_scope(address: str) -> str:
    if address in ("", "0.0.0.0", "::"):  # noqa: S104 (reading a bind address, not binding)
        return "public"
    ip = ipaddress.ip_address(address)
    if ip.is_loopback:
        return "local"
    return "public" if ip.is_global else "private"


def _published(raw: dict[str, Any]) -> Iterable[tuple[dict[str, Any], dict[str, Any]]]:
    for container in (raw.get("containers") or {}).get("containers") or []:
        for row in container.get("published") or []:
            yield container, row


def _listeners(raw: dict[str, Any]) -> list[dict[str, Any]]:
    rows = raw.get("listeners")
    return rows if isinstance(rows, list) else []


def public_ports(raw: dict[str, Any]) -> list[int]:
    """Ports bound to a public address, to ask from outside whether they really answer."""
    ports = {int(row["port"]) for row in _listeners(raw) if row["scope"] == "public"}
    ports |= {
        int(row["port"])
        for _, row in _published(raw)
        if _bound_scope(str(row["address"])) == "public"
    }
    return sorted(ports)


RANK = {"public": 2, "private": 1, "local": 0}


def port_table(
    raw: dict[str, Any], answered: set[int] | None, firewall_allows: set[int] | None = None
) -> list[dict[str, Any]]:
    """firewall_allows: what the host's cloud firewall lets in, when known. It beats answered,
    because a connection from this same box never passes through that firewall."""
    rows: dict[int, dict[str, Any]] = {}

    def add(port: int, address: str, scope: str, container: str = "") -> None:
        row = rows.setdefault(
            port, {"port": port, "addresses": [], "scope": scope, "container": ""}
        )
        if address and address not in row["addresses"]:
            row["addresses"].append(address)
        if RANK[scope] > RANK[row["scope"]]:
            row["scope"] = scope
        row["container"] = row["container"] or container

    for row in _listeners(raw):
        add(int(row["port"]), str(row["address"]), str(row["scope"]))
    for container, row in _published(raw):
        address = str(row["address"])
        add(int(row["port"]), address, _bound_scope(address), str(container["name"]))
    for row in rows.values():
        if row["scope"] != "public":
            row["exposure"] = row["scope"]
        elif firewall_allows is not None:
            row["exposure"] = "public" if row["port"] in firewall_allows else "firewalled"
        elif answered is None:
            row["exposure"] = "unknown"
        else:
            row["exposure"] = "public" if row["port"] in answered else "firewalled"
    return [rows[p] for p in sorted(rows)]


def _port_findings(
    table: list[dict[str, Any]], host: str, ssh_port: int, risky: Iterable[int]
) -> list[FindingIn]:
    skip = EXPECTED_PORTS | {ssh_port} | set(risky)
    out: list[FindingIn] = []
    for row in table:
        port = int(row["port"])
        if row["exposure"] != "public" or port in skip:
            continue
        who = row["container"]
        summary = f"Port {port} is open on every network address and answers on the public address."
        if who:
            summary += f" Docker publishes it for {who}, and Docker's rules go around ufw."
        out.append(
            _finding(
                f"server.port_exposed.{port}",
                Severity.medium,
                f"Port {port} is reachable from outside",
                f"{host}:{port}",
                summary,
                "If it shouldn't be public, bind it to 127.0.0.1 (in compose: "
                f'"127.0.0.1:{port}:{port}") or close it in your host\'s firewall.',
                {"port": port, "container": who, "addresses": row["addresses"]},
            )
        )
    return out


def _key_id(key: dict[str, Any]) -> tuple[str, str]:
    return (str(key.get("user")), str(key.get("fingerprint")))


def _account_findings(
    accounts: dict[str, Any], host: str, previous: dict[str, Any]
) -> list[FindingIn]:
    out: list[FindingIn] = []
    uid0 = accounts.get("uid0_extra") or []
    if uid0:
        out.append(
            _finding(
                "server.account.uid0",
                Severity.critical,
                "Another account has full root rights",
                host,
                f"Besides root, these accounts have user ID 0: {', '.join(uid0)}. Attackers add "
                "these to stay in.",
                "If you didn't make it, treat the box as broken into. Otherwise remove it: "
                "sudo userdel <name>",
                {"accounts": uid0},
            )
        )
    empty = accounts.get("empty_password") or []
    if empty:
        out.append(
            _finding(
                "server.account.empty_password",
                Severity.critical,
                "Accounts have an empty password",
                host,
                f"These accounts have no password at all: {', '.join(empty)}.",
                "Lock each one: sudo passwd -l <name>",
                {"accounts": empty},
            )
        )
    open_sudo = [name for name in accounts.get("nopasswd") or [] if name != "root"]
    if open_sudo:
        out.append(
            _finding(
                "server.account.nopasswd",
                Severity.info,
                "sudo works without a password for some accounts",
                host,
                f"These can become root with no password: {', '.join(open_sudo)}. Common on "
                "cloud images, but anyone who gets in as them is root at once.",
                "Remove NOPASSWD from the matching line in /etc/sudoers.d if you don't need it.",
                {"accounts": open_sudo},
            )
        )
    docker_group = (accounts.get("admin_groups") or {}).get("docker") or []
    if docker_group:
        out.append(
            _finding(
                "server.account.docker_group",
                Severity.info,
                "Accounts in the docker group can become root",
                host,
                f"Members can run a container that mounts the whole host: "
                f"{', '.join(docker_group)}.",
                "Keep only the people you'd give root to: sudo gpasswd -d <name> docker",
                {"accounts": docker_group},
            )
        )
    before = (previous.get("accounts") or {}).get("ssh_keys")
    if isinstance(before, list):
        known = {_key_id(k) for k in before}
        new = [k for k in accounts.get("ssh_keys") or [] if _key_id(k) not in known]
        if new:
            names = ", ".join(sorted({str(k["user"]) for k in new}))
            out.append(
                _finding(
                    "server.ssh_key_new",
                    Severity.medium,
                    "A new SSH key can log in",
                    host,
                    f"A key was added since the last audit for: {names}. If it wasn't you, "
                    "someone may have kept a way in.",
                    "Compare it with your own: ssh-keygen -lf ~/.ssh/id_ed25519.pub. Remove any "
                    "you don't know from authorized_keys.",
                    {"keys": new},
                )
            )
    return out


def _part(raw: dict[str, Any], name: str, errors: list[str]) -> dict[str, Any]:
    part = raw.get(name)
    if not isinstance(part, dict):
        return {}
    if "error" in part:
        errors.append(name)
        return {}
    return part


def findings_from_inventory(
    raw: dict[str, Any],
    host: str,
    *,
    previous: dict[str, Any] | None = None,
    today: date | None = None,
    ssh_port: int = 22,
    answered: set[int] | None = None,
    firewall_allows: set[int] | None = None,
    risky: Iterable[int] = (),
    disk_pct: int = DISK_MEDIUM,
    memory_pct: int = MEMORY_MEDIUM,
) -> tuple[list[FindingIn], dict[str, Any]]:
    """Findings and the audit data the Server page shows. previous is the last finished audit's
    data; answered holds the ports that answered from outside (None: nothing was asked)."""
    previous = previous or {}
    today = today or date.today()  # noqa: DTZ011 (a calendar date for a support end date)
    errors: list[str] = []
    health = _part(raw, "health", errors)
    kernel = _part(raw, "kernel", errors)
    os_info = _part(raw, "os", errors)
    containers = _part(raw, "containers", errors)
    accounts = _part(raw, "accounts", errors)
    if isinstance(raw.get("listeners"), dict):
        errors.append("listeners")

    os_findings, os_data = _os_findings(os_info, host, today)
    rows = containers.get("containers") or []
    table = port_table(raw, answered, firewall_allows)
    findings = [
        *health_findings(health, host, disk_pct=disk_pct, memory_pct=memory_pct),
        *_kernel_findings(kernel, host),
        *os_findings,
        *container_findings(rows, host),
        *_port_findings(table, host, ssh_port, risky),
        *_account_findings(accounts, host, previous),
    ]
    if int(health.get("oom_kills") or 0) > 0:
        findings.append(
            _finding(
                "server.oom_kills",
                Severity.info,
                f"Out of memory {health['oom_kills']} times since the last boot",
                host,
                "The kernel killed processes to free memory.",
                "Look at the biggest containers under Machine health.",
                {"oom_kills": health["oom_kills"]},
            )
        )
    data: dict[str, Any] = {
        "health": health,
        "kernel": kernel,
        "os": os_data,
        "containers": rows,
        "docker_found": containers.get("data_found"),
        "accounts": accounts,
        "ports": table,
    }
    if errors:
        data["inventory_errors"] = sorted(errors)
    return findings, data
