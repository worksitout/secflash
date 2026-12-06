"""Runs one server audit job: loads the server, runs the outside-in checks with the wider port check
and, for the server SecFlash runs on, the inside checks (Lynis + AIDE via host-audit), the
inventory (health, kernel, containers, accounts, ports) and unpatched packages. Stores the result
on its ServerAudit row, stamps the server's last audit time and alerts on new issues. Not heavy.
When the local server's own host isn't public (often localhost), only its outside part is skipped.
A part that can't run is a note in the audit's data, never a failed audit. The local server's
package names and versions also feed the inventory for threat matching.

Uses: app.models, app.services.server_audits, worker.jobs.server (outside, ports, inside,
hostaudit, machine, packages), worker.jobs.threats.inventory, core.targets.
Used by: worker.main (job kind "server_audit").
"""

import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import CloudCheck, Job, Server, ServerAudit
from app.services import alert_topics
from app.services.server_audits import alert_new_issues
from core.findings import SEVERITY_RANK
from core.targets import TargetBlocked
from worker.jobs.base import JobSkipped
from worker.jobs.server import hostaudit, machine, packages, ports
from worker.jobs.server.inside import findings_from_host_audit
from worker.jobs.server.outside import AuditResult, audit_outside
from worker.jobs.threats import inventory

log = logging.getLogger("secflash.worker")

KIND = "server_audit"


def add_inside(result: AuditResult, host: str) -> None:
    """Inside checks for the local server. A broken host-audit never fails the outside results."""
    if not hostaudit.configured():
        result.data["inside"] = False
        return
    try:
        raw = hostaudit.run_host_audit()
    except hostaudit.HostAuditError as exc:
        result.data.update({"inside": False, "inside_error": str(exc)[:300]})
        return
    findings, data = findings_from_host_audit(raw, host)
    result.findings += findings
    result.data.update(data)


# Hosting checks that record each machine's firewall: (provider, its list in data, its name).
FIREWALLS = (("hetzner", "servers", "Hetzner"), ("digitalocean", "droplets", "DigitalOcean"))


def cloud_firewall(db: Session, hostname: str) -> tuple[str, set[int]] | None:
    """Whose firewall covers this box and the ports it lets in, from the newest hosting checks,
    matched by machine name. None: on neither host, no firewall, a rule too wide to list, or
    two machines with that name (DigitalOcean allows it), where we can't tell which one this is."""
    for provider, key, name in FIREWALLS:
        row = db.get(CloudCheck, provider)
        named = [m for m in (row.data if row else {}).get(key) or [] if m.get("name") == hostname]
        if not hostname or len(named) != 1 or not named[0].get("firewalled"):
            continue
        # A check saved before the ports were recorded has no list: unknown, not "all blocked".
        if named[0].get("allows_wide_range") or "allowed_ports" not in named[0]:
            return None
        return name, {int(p) for p in named[0]["allowed_ports"]}
    return None


def add_inventory(
    db: Session, result: AuditResult, server: Server, previous: dict[str, Any]
) -> None:
    """What's on the box and what's reachable. Only once the inside checks are known to work."""
    try:
        raw = hostaudit.run_inventory()
    except Exception as exc:  # noqa: BLE001 (the rest of the audit still stands)
        result.data["inventory_error"] = str(exc)[:300]
        return
    address = result.data.get("address")
    answered = set(ports.scan(str(address), machine.public_ports(raw))) if address else None
    firewall = cloud_firewall(db, str(raw.get("hostname") or ""))
    allowed = firewall[1] if firewall else None
    findings, data = machine.findings_from_inventory(
        raw,
        server.host,
        previous=previous,
        ssh_port=server.ssh_port,
        answered=answered,
        firewall_allows=allowed,
        risky=result.data.get("risky_open_ports") or [],
        disk_pct=alert_topics.number(db, alert_topics.DISK),
        memory_pct=alert_topics.number(db, alert_topics.MEMORY),
    )
    # One port, one finding: the inside view knows more than the outside one.
    exposed = {f.check_id.rsplit(".", 1)[1] for f in findings if ".port_exposed." in f.check_id}
    result.findings = [
        f
        for f in result.findings
        if not (".port_unexpected." in f.check_id and f.check_id.rsplit(".", 1)[1] in exposed)
    ]
    result.findings += findings
    result.data.update(data)
    if firewall:
        result.data["firewall"] = firewall[0]


def add_packages(result: AuditResult, host: str) -> dict[str, Any] | None:
    """Unpatched packages. Returns host-audit's package list, for the inventory."""
    try:
        raw = hostaudit.run_packages()
    except Exception as exc:  # noqa: BLE001 (the rest of the audit still stands)
        result.data["packages"] = {"checked": False, "reason": str(exc)[:300]}
        return None
    findings, data = packages.check(raw, host)
    result.findings += findings
    result.data["packages"] = data
    return raw


def save_inventory(db: Session, server: Server, raw: dict[str, Any] | None) -> None:
    """Names and versions for threat matching. Failing here never fails the audit."""
    if raw is None:
        return
    try:
        with db.begin_nested():
            inventory.update_server(db, server, raw)
    except Exception as exc:  # noqa: BLE001 (the audit's own results still stand)
        log.warning("server inventory wasn't saved: %s", exc)


def add_wider_outside(result: AuditResult, server: Server, previous: dict[str, Any]) -> None:
    ports.check_open_ports(result, server.host, server.ssh_port, previous=previous)
    ports.check_host_key(result, server.host, server.ssh_port, previous)
    ports.check_ipv6(result, server.host, server.ssh_port)


def last_finished_data(db: Session, audit: ServerAudit) -> dict[str, Any]:
    """The data of the audit before this one, for "new since the last audit"."""
    data = db.scalar(
        select(ServerAudit.data)
        .where(
            ServerAudit.server_id == audit.server_id,
            ServerAudit.status == "done",
            ServerAudit.id != audit.id,
        )
        .order_by(ServerAudit.id.desc())
        .limit(1)
    )
    return dict(data or {})


def local_outside(host: str, ssh_port: int) -> AuditResult:
    """Outside checks of the box SecFlash runs on. Its host comes from SECFLASH_BASE_URL, which
    is often localhost (reached over an SSH tunnel) until a domain is set. The SSRF guard is right
    to refuse that: from inside, "localhost" is the worker's own container, not what the internet
    sees. So the outside part is skipped with a plain reason and the inside checks still run."""
    try:
        result = audit_outside(host, ssh_port)
    except TargetBlocked as exc:
        return AuditResult(
            data={
                "host": host,
                "outside": False,
                "outside_skipped": (
                    f"Outside checks skipped: {exc}, and from inside the server that isn't "
                    "what the internet sees. They run once SECFLASH_BASE_URL is this server's "
                    "public domain."
                ),
            }
        )
    result.data["outside"] = True
    return result


def run_server_audit(db: Session, job: Job) -> None:
    audit = db.get(ServerAudit, int(job.payload["audit_id"]))
    if audit is None:
        raise JobSkipped("audit no longer exists")
    server = db.get(Server, audit.server_id)
    if server is None:
        raise JobSkipped("server no longer exists")
    audit.status = "running"
    db.commit()
    previous = last_finished_data(db, audit)
    try:
        if server.is_local:
            result = local_outside(server.host, server.ssh_port)
            add_wider_outside(result, server, previous)
            add_inside(result, server.host)
            if result.data.get("inside"):
                add_inventory(db, result, server, previous)
                save_inventory(db, server, add_packages(result, server.host))
        else:
            result = audit_outside(server.host, server.ssh_port)
            add_wider_outside(result, server, previous)
    except TargetBlocked as exc:
        audit.status, audit.error, audit.finished_at = "failed", str(exc), utcnow()
        db.commit()
        raise JobSkipped(f"blocked by the SSRF guard: {exc}") from exc
    except Exception as exc:
        audit.status, audit.error, audit.finished_at = "failed", str(exc)[:500], utcnow()
        db.commit()
        raise
    ordered = sorted(result.findings, key=lambda f: -SEVERITY_RANK[f.severity])
    audit.findings = [f.model_dump(mode="json") for f in ordered]
    audit.data = result.data
    audit.status = "done"
    audit.finished_at = server.last_audit_at = utcnow()
    alert_new_issues(db, server, audit)
    db.commit()
