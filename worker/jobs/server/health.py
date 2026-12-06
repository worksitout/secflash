"""Machine health of the box SecFlash runs on, every minute unless someone set another timing
on the Schedules page: a quick read through host-audit
(files only, no daemon) saved on the server's row for the Server page, with one alert when a disk
fills up, memory runs low, the processor stays busy (only when that alert is switched on) or the
kernel starts killing processes. A problem alerts once, and again
only after it went away: for kills that means after a day without one (KILLS_QUIET), so a box that
kills a process every hour says so once, not every hour. Runs on the job queue like every other
check. How full or busy, and which of the three alert at all, is set on the Alerts page
(alert_topics). Each alert links to the server's page.

Uses: app.models (Job, Server), app.services (alerts, alert_texts, alert_topics, schedules),
worker.jobs.server (hostaudit, machine),
worker.queue. Used by: worker.main (kind "server_health"), worker.scheduling (queuing with no
light worker), worker.light.
"""

from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Job, Server
from app.services import alert_topics, schedules
from app.services.alert_texts import render
from app.services.alerts import create_alert
from core.findings import FindingIn
from worker.jobs.base import JobSkipped
from worker.jobs.server import hostaudit, machine
from worker.queue import enqueue

KIND = "server_health"
ALERT_KIND = "server_health"
# Out-of-memory kills count as one ongoing problem until this long passes without a new one.
KILLS_QUIET = timedelta(hours=24)


def queue_due_health(db: Session) -> None:
    if not hostaudit.configured():
        return
    server = db.scalar(select(Server).where(Server.is_local.is_(True)).limit(1))
    every = schedules.every(db, schedules.HEALTH)
    if server is None or every is None:
        return
    if server.health_at and server.health_at > utcnow() - every:
        return
    waiting = select(Job.id).where(Job.kind == KIND, Job.status.in_(("queued", "running")))
    if db.scalar(waiting.limit(1)) is None:
        enqueue(db, KIND, {"server_id": server.id}, max_attempts=1)
        db.commit()


def run_server_health(db: Session, job: Job) -> None:
    server = db.get(Server, int(job.payload["server_id"]))
    if server is None:
        raise JobSkipped("server no longer exists")
    before = dict(server.health or {})
    server.health_at = utcnow()
    try:
        reading = hostaudit.run_health()
    except hostaudit.HostAuditError as exc:
        server.health = {**before, "error": str(exc)[:300]}
        db.commit()
        return
    problems = machine.health_findings(
        reading,
        server.host,
        disk_pct=alert_topics.number(db, alert_topics.DISK),
        memory_pct=alert_topics.number(db, alert_topics.MEMORY),
    )
    alerted = set(before.get("alerted") or [])
    on = alert_topics.topics_on(db)
    # Read only while its alert is on, so switching it on later still alerts on a busy box.
    busy = (
        machine.cpu_finding(reading, server.host, alert_topics.number(db, alert_topics.CPU))
        if "server_cpu" in on
        else None
    )
    if busy is not None:
        problems.append(busy)
    for problem in problems:
        if problem.check_id not in alerted and _part(problem.check_id) in on:
            title, message = _alert_text(db, server.name, problem)
            create_alert(
                db,
                ALERT_KIND,
                title,
                message,
                severity=problem.severity.value,
                link=f"/servers/{server.id}",
            )
    kills = int(reading.get("oom_kills") or 0)
    was = before.get("oom_kills")
    last_kill = before.get("oom_last_kill_at")
    if isinstance(was, int) and kills > was:
        if "server_memory" in on and _kills_are_news(last_kill, server.health_at):
            title, message = render(db, ALERT_KIND, "oom", server=server.name)
            create_alert(
                db,
                ALERT_KIND,
                title,
                message,
                severity="medium",
                link=f"/servers/{server.id}",  # its page lists the biggest containers
            )
        last_kill = server.health_at.isoformat()
    server.health = {
        **reading,
        "alerted": sorted(p.check_id for p in problems),
        "oom_last_kill_at": last_kill,
    }
    db.commit()


def _alert_text(db: Session, name: str, problem: FindingIn) -> tuple[str, str]:
    """ "box: The disk is 91% full"; the load reads "CPU load on box: 93% for 15 minutes"."""
    if problem.check_id == "server.cpu_busy":
        load = problem.title.removeprefix(machine.CPU_TITLE)
        return render(db, ALERT_KIND, "cpu", server=name, load=load, details=problem.summary)
    return render(
        db, ALERT_KIND, "problem", server=name, problem=problem.title, details=problem.summary
    )


def _part(check_id: str) -> str:
    """The switch on the Alerts page a health problem belongs to."""
    if check_id.startswith("server.disk_full"):
        return "server_disk"
    return "server_cpu" if check_id == "server.cpu_busy" else "server_memory"


def _kills_are_news(last_kill: object, now: datetime) -> bool:
    """Whether a new kill starts a new problem: none before, or the last one a day or more ago."""
    if not isinstance(last_kill, str):
        return True
    return now - datetime.fromisoformat(last_kill) >= KILLS_QUIET
