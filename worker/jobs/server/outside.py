"""Outside-in server audit: what anyone on the internet can see of a server, without logging in.

Four checks, all through the SSRF guard (the host must resolve to public addresses only):
- open ports from a fixed list of services that should never face the internet (databases,
  the Docker API, admin panels), by plain TCP connect;
- SSH: the version banner, and which login methods the server offers (OpenSSH's own client asks
  for "none" and reads the refusal), so "accepts passwords" shows without trying one;
- SSH algorithms: ssh-audit lists the key exchanges, host keys, ciphers and MACs offered and
  which are broken or weak (worker.jobs.server.sshaudit);
- the bare IP: whether a site answers on http://<ip>/ with no host name (a default site, or the
  app itself reachable around a CDN or firewall in front).
Nothing is attacked and no login is attempted.
Uses: core.targets, core.findings, socket, subprocess (ssh), worker.jobs.server.sshaudit.
Used by: worker.jobs.server.audit, worker.jobs.server.verify.
"""

import re
import shutil
import socket
import subprocess  # noqa: S404 (fixed binary, no shell)
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from core.findings import Category, FindingIn, Severity
from core.targets import get_capped, guarded_client, resolve_checked
from worker.jobs.server import sshaudit

# Port -> (service, severity, why it matters). 80/443 and the server's SSH port are expected.
RISKY_PORTS: dict[int, tuple[str, Severity, str]] = {
    2375: ("Docker API (no TLS)", Severity.critical, "anyone can run containers as root"),
    2376: ("Docker API", Severity.critical, "the Docker API controls the whole box"),
    5432: ("PostgreSQL", Severity.critical, "the database is open to password guessing"),
    3306: ("MySQL / MariaDB", Severity.critical, "the database is open to password guessing"),
    6379: ("Redis", Severity.critical, "Redis often has no password at all"),
    27017: ("MongoDB", Severity.critical, "MongoDB often has no password at all"),
    9200: ("Elasticsearch", Severity.critical, "the search index can often be read by anyone"),
    11211: ("Memcached", Severity.critical, "cached data is readable and it amplifies DDoS"),
    10250: ("Kubelet", Severity.critical, "the Kubelet API can run commands in containers"),
    5678: ("n8n", Severity.medium, "an automation panel with your credentials behind it"),
    9000: ("Portainer / admin panel", Severity.medium, "a container admin panel"),
    9443: ("Portainer (HTTPS)", Severity.medium, "a container admin panel"),
    8080: ("Alternate web port", Severity.medium, "often an admin panel or an unproxied app"),
    3000: ("Dev server / Grafana", Severity.medium, "often a dev server or dashboard"),
    9090: ("Prometheus / Cockpit", Severity.medium, "metrics or a server admin panel"),
    21: ("FTP", Severity.medium, "FTP sends passwords in plain text"),
    23: ("Telnet", Severity.critical, "Telnet sends passwords in plain text"),
    3389: ("Remote Desktop", Severity.medium, "a common target for password guessing"),
    # AI and vector tools on their own default ports. Chroma (8000), Weaviate (8080) and Open
    # WebUI (3000, 8080) share theirs with too much else to be named from a port: the admin
    # panels check knows them by their answer instead.
    11434: ("Ollama", Severity.critical, "Ollama has no login: anyone can run and delete models"),
    6333: ("Qdrant", Severity.critical, "Qdrant has no password until an API key is set"),
    6334: ("Qdrant (gRPC)", Severity.critical, "Qdrant has no password until an API key is set"),
    8888: ("Jupyter", Severity.medium, "a notebook server runs code for whoever gets in"),
    7860: ("Gradio", Severity.medium, "a model demo page, usually with no login"),
}
CONNECT_TIMEOUT = 3.0
SSH_TIMEOUT = 12
PASSWORD_METHODS = {"password", "keyboard-interactive"}


@dataclass
class AuditResult:
    findings: list[FindingIn] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)


def _open(addr: str, port: int) -> bool:
    try:
        with socket.create_connection((addr, port), timeout=CONNECT_TIMEOUT):
            return True
    except OSError:
        return False


def open_ports(addr: str, ports: list[int]) -> list[int]:
    with ThreadPoolExecutor(max_workers=8) as pool:
        hits = pool.map(lambda p: (p, _open(addr, p)), ports)
    return sorted(p for p, ok in hits if ok)


def ssh_banner(addr: str, port: int) -> str:
    """The first line an SSH server sends, e.g. 'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13'."""
    try:
        with socket.create_connection((addr, port), timeout=CONNECT_TIMEOUT) as s:
            s.settimeout(CONNECT_TIMEOUT)
            raw = s.recv(256)
    except OSError:
        return ""
    line = raw.split(b"\n", 1)[0].decode("ascii", "replace").strip()
    return line if line.startswith("SSH-") else ""


def parse_auth_methods(stderr: str) -> list[str]:
    """'Permission denied (publickey,password).' -> ['publickey', 'password']."""
    m = re.search(r"Permission denied \(([^)]*)\)", stderr)
    return [x.strip() for x in m.group(1).split(",") if x.strip()] if m else []


def ssh_auth_methods(addr: str, port: int) -> list[str] | None:
    """Ask the server which login methods it offers, by offering none. None: couldn't tell."""
    ssh = shutil.which("ssh")
    if ssh is None:
        return None
    args = [
        ssh, "-F", "/dev/null", "-T", "-p", str(port), "-l", "secflash-audit",
        "-o", "BatchMode=yes", "-o", "PreferredAuthentications=none",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "-o", f"ConnectTimeout={CONNECT_TIMEOUT:.0f}", "-o", "LogLevel=ERROR",
        addr, "true",
    ]  # fmt: skip
    try:
        r = subprocess.run(  # noqa: S603 (fixed binary and arguments, addr is SSRF-checked)
            args, capture_output=True, text=True, timeout=SSH_TIMEOUT, stdin=subprocess.DEVNULL
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    methods = parse_auth_methods(r.stderr)
    return methods or None


def bare_ip_site(addr: str) -> dict[str, Any] | None:
    """What http://<ip>/ answers with no host name, or None when nothing useful answers."""
    host = f"[{addr}]" if ":" in addr else addr
    try:
        with guarded_client(timeout=8, follow_redirects=False) as client:
            r, body = get_capped(client, f"http://{host}/", 64_000)
    except Exception:  # noqa: BLE001 (no answer is the good case)
        return None
    if r.status_code != 200:
        return None
    m = re.search(rb"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    title = m.group(1).decode("utf-8", "replace").strip()[:120] if m else ""
    return {"status": r.status_code, "title": title, "server": r.headers.get("server", "")}


def ssh_algorithms(addr: str, port: int) -> dict[str, Any]:
    """ssh-audit's raw JSON for an address already checked by the SSRF guard."""
    return sshaudit.run_ssh_audit(addr, port)


def add_ssh_audit(out: AuditResult, host: str, addr: str, port: int) -> None:
    """ssh-audit's findings; a broken run is noted in the data, never fails the audit."""
    try:
        data = ssh_algorithms(addr, port)
    except sshaudit.SshAuditError as exc:
        out.data["ssh_audit_error"] = str(exc)[:300]
        return
    out.data["ssh_audit"] = {
        "weak": sshaudit.weak_algorithms(data),
        "cves": len(data.get("cves") or []),
    }
    out.data["ssh_host_keys"] = sshaudit.host_keys(data)
    out.findings += sshaudit.findings(data, host, port)


def audit_outside(
    host: str, ssh_port: int, ports: dict[int, tuple[str, Severity, str]] | None = None
) -> AuditResult:
    ports = RISKY_PORTS if ports is None else ports
    addrs = resolve_checked(host, ssh_port)  # raises TargetBlocked for private / internal hosts
    addr = next((a for a in addrs if ":" not in a), addrs[0])
    out = AuditResult(data={"host": host, "address": addr})

    found = open_ports(addr, sorted(ports))
    out.data["risky_open_ports"] = found
    for port in found:
        service, severity, why = ports[port]
        out.findings.append(
            FindingIn(
                check_id=f"server.port_open.{port}",
                category=Category.security,
                severity=severity,
                title=f"{service} is open to the internet (port {port})",
                location=f"{host}:{port}",
                summary=f"Port {port} answers from outside: {why}.",
                evidence={"port": port, "address": addr},
                fix=f"Close port {port} in the firewall (ufw or your host's firewall) or bind the "
                f"service to 127.0.0.1. Reach it over SSH or WireGuard instead.",
            )
        )

    banner = ssh_banner(addr, ssh_port)
    out.data["ssh_banner"] = banner
    if banner:
        methods = ssh_auth_methods(addr, ssh_port)
        out.data["ssh_auth_methods"] = methods
        if methods and PASSWORD_METHODS & set(methods):
            out.findings.append(
                FindingIn(
                    check_id="server.ssh_password_login",
                    category=Category.security,
                    severity=Severity.medium,
                    title="SSH accepts password logins",
                    location=f"{host}:{ssh_port}",
                    summary="The server offers password login over SSH, so bots can keep "
                    "guessing passwords.",
                    evidence={"methods": methods, "banner": banner},
                    fix="Use SSH keys only: set PasswordAuthentication no and "
                    "KbdInteractiveAuthentication no in /etc/ssh/sshd_config, then restart ssh.",
                )
            )
        add_ssh_audit(out, host, addr, ssh_port)

    site = bare_ip_site(addr)
    out.data["bare_ip"] = site
    if site is not None:
        out.findings.append(
            FindingIn(
                check_id="server.bare_ip_site",
                category=Category.security,
                severity=Severity.info,
                title="A site answers on the server's bare IP",
                location=f"http://{addr}/",
                summary="Visiting the IP with no host name shows a page"
                + (f" ({site['title']})" if site["title"] else "")
                + ". If an app is behind Cloudflare or a firewall, it may be reachable around it.",
                evidence=site,
                fix="Make the default site return nothing (Caddy: no catch-all site; nginx: "
                "return 444 in the default server), and only accept the CDN's addresses.",
            )
        )
    return out
