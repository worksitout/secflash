"""The DMARC reports jobs (light worker, no heavy tool). dmarc_read reads the report mails that
arrived since the last read, stores each new report's rows (the sending address, its confirmed host
name and country, counts and results, never an address or message text), and turns the last 30
days into issues (source "dmarc_reports"). dmarc_test only logs in and opens the folder, for Test
the connection. queue_due_dmarc queues one due mailbox per pass, the one waiting longest.
The mailbox is never changed by a read: the folder opens read-only and the last mail number read
is remembered. Only "move read reports" moves a mail, to <folder>/Done, where the server can MOVE.
A run reads at most MAX_MAILS mails; the rest wait for the next run. Rows older than KEEP_DAYS go.
Uses: app.models, app.services (app_gate, dmarc, findings), core.dmarc_senders, worker.queue,
worker.jobs.dmarc (imap, parse, names, findings), worker.jobs.email_dns (mail_domain).
Used by: worker.main, worker.light, worker.scheduling.
"""

import hashlib
import imaplib
import logging
from collections.abc import Callable
from datetime import datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, DmarcMailbox, DmarcRecord, DmarcReport, Finding, Job
from app.services import app_gate, dmarc
from app.services.findings import record_results
from core.dmarc_senders import service_for
from worker.jobs.dmarc import findings as say
from worker.jobs.dmarc.imap import MailboxError, ReportBox, connect
from worker.jobs.dmarc.names import Namer
from worker.jobs.dmarc.parse import Report, reports_in_mail
from worker.jobs.email_dns import mail_domain
from worker.queue import enqueue

log = logging.getLogger("secflash.worker.dmarc")

READ_KIND = dmarc.READ_KIND
TEST_KIND = dmarc.TEST_KIND
MAX_MAILS = 200
ISSUE_DAYS = 30
KEEP_DAYS = 120
DONE = "Done"
STOPPED = "The mail server stopped answering. The next read tries again."
# What a session can raise besides MailboxError: the server hung up or answered nonsense.
DROPPED = (imaplib.IMAP4.error, OSError, EOFError)

Connect = Callable[[str, int], ReportBox]


def queue_due_dmarc(db: Session, *, now: datetime | None = None) -> None:
    waiting = select(Job.id).where(Job.kind == READ_KIND, Job.status.in_(dmarc.LIVE))
    if db.scalar(waiting.limit(1)) is not None:
        return
    now = now or utcnow()
    boxes = db.scalars(
        select(DmarcMailbox)
        .where(DmarcMailbox.every_hours > 0, DmarcMailbox.password_enc.is_not(None))
        .order_by(DmarcMailbox.read_at.asc().nulls_first(), DmarcMailbox.app_id)
    )
    for box in boxes:
        if box.read_at is not None and box.read_at > now - timedelta(hours=box.every_hours):
            continue
        app = db.get(App, box.app_id)
        if app is None or not app_gate.is_open(db, app):
            continue
        enqueue(db, READ_KIND, {"app_id": box.app_id}, max_attempts=1)
        db.commit()
        return


def related(domain: str, report_domain: str) -> bool:
    """Whether a report is about the app's mail domain: the same, a parent (the organisational
    domain's policy) or a subdomain."""
    a, b = domain.lower(), report_domain.lower()
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def _session(box: DmarcMailbox, opener: Connect | None) -> ReportBox:
    session = (opener or connect)(box.host, box.port)
    try:
        session.login(box.username, dmarc.password(box))
    except BaseException:
        session.close()
        raise
    return session


def run_dmarc_test(db: Session, job: Job, *, opener: Connect | None = None) -> None:
    box = db.get(DmarcMailbox, int(job.payload["app_id"]))
    if box is None:
        return
    try:
        session = _session(box, opener)
        try:
            opened = session.open(box.folder)
        finally:
            session.close()
        box.test_status = "ok"
        n = opened.messages
        box.test_message = f"Connected: {n:,} mail{'s' if n != 1 else ''} in {box.folder}"
    except MailboxError as exc:
        box.test_status, box.test_message = "failed", str(exc)[:500]
    except DROPPED:
        box.test_status, box.test_message = "failed", STOPPED
    box.test_at = utcnow()
    db.commit()


def report_key(report: Report) -> str:
    """What tells two reports apart. Report ids often look like mail addresses
    ("123@mail.example"), so only a hash of the id is kept."""
    return hashlib.sha256(report.report_id.encode()).hexdigest()[:40]


def _store(db: Session, app: App, report: Report, namer: Namer) -> bool:
    """Save one report and its rows; False when it was read before."""
    key = report_key(report)
    seen = select(DmarcReport.id).where(
        DmarcReport.app_id == app.id,
        DmarcReport.org == report.org,
        DmarcReport.report_id == key,
    )
    if db.scalar(seen) is not None:
        return False
    saved = DmarcReport(
        app_id=app.id,
        org=report.org,
        report_id=key,
        domain=report.domain,
        policy=report.policy,
        day=report.day,
        begin_at=report.begin,
        end_at=report.end,
    )
    db.add(saved)
    db.flush()
    for row in report.rows:
        hostname, country = namer.name(row.source_ip)
        dkim_domain = row.dkim_domain if row.dkim_pass else ""
        db.add(
            DmarcRecord(
                report_id=saved.id,
                app_id=app.id,
                day=report.day,
                org=report.org[:255],
                source_ip=row.source_ip,
                hostname=hostname,
                service=service_for(hostname, dkim_domain),
                country=country,
                count=row.count,
                disposition=row.disposition,
                reason=row.reason,
                spf_aligned=row.spf_aligned,
                dkim_aligned=row.dkim_aligned,
                spf_pass=row.spf_pass,
                dkim_pass=row.dkim_pass,
                dkim_domain=dkim_domain,
            )
        )
    return True


def _read(db: Session, app: App, box: DmarcMailbox, session: ReportBox, namer: Namer) -> int:
    """Read the new mails; returns how many new reports were stored."""
    domain = mail_domain(app.host or "")
    moving = box.move_done and session.can_move()
    opened = session.open(box.folder, readonly=not moving)
    if opened.uidvalidity != box.uid_validity:
        box.uid_validity, box.last_uid = opened.uidvalidity, 0  # the folder was made anew
    done_folder = ""
    if moving:
        done_folder = f"{box.folder}{session.delimiter(box.folder)}{DONE}"
        session.ensure_folder(done_folder)
    new = 0
    for uid in session.uids_after(box.last_uid)[:MAX_MAILS]:
        raw = session.fetch(uid)
        reports, bad = reports_in_mail(raw) if raw is not None else ([], 1)
        if bad:
            log.info(
                "app %s: %s report attachment(s) in mail %s couldn't be read", app.id, bad, uid
            )
        ours = [r for r in reports if related(domain, r.domain)]
        for report in ours:
            if _store(db, app, report, namer):
                new += 1
        box.last_uid = uid
        db.commit()  # each mail once: a crash later doesn't read it again
        # Only this domain's reports move: a mailbox shared with another app keeps the rest.
        if done_folder and ours:
            session.move(uid, done_folder)
    return new


def _namer(db: Session, app: App, now: datetime) -> Namer:
    """A namer that already knows the addresses of the last 30 days, so only new ones cost DNS."""
    namer = Namer()
    since = now.date() - timedelta(days=ISSUE_DAYS)
    known = select(DmarcRecord.source_ip, DmarcRecord.hostname, DmarcRecord.country).where(
        DmarcRecord.app_id == app.id, DmarcRecord.day >= since
    )
    for ip, host, cc in db.execute(known):
        namer.known[ip] = (host, cc)
    return namer


def _issues(db: Session, app: App, box: DmarcMailbox, today: datetime) -> None:
    since = today.date() - timedelta(days=ISSUE_DAYS - 1)
    rows = db.scalars(
        select(DmarcRecord).where(DmarcRecord.app_id == app.id, DmarcRecord.day >= since)
    )
    newest = db.scalar(
        select(DmarcReport.domain)
        .where(DmarcReport.app_id == app.id)
        .order_by(DmarcReport.day.desc(), DmarcReport.id.desc())
        .limit(1)
    )
    domain = newest or mail_domain(app.host or "")
    found = say.findings_for(domain, list(rows))

    def silent(f: Finding) -> bool:
        return f.check_id == say.UNKNOWN and not box.alert_unknown

    record_results(db, app, say.SOURCE, found, silent=silent)


def run_dmarc_read(
    db: Session,
    job: Job,
    *,
    opener: Connect | None = None,
    namer: Namer | None = None,
    now: datetime | None = None,
) -> None:
    now = now or utcnow()
    app = db.get(App, int(job.payload["app_id"]))
    box = db.get(DmarcMailbox, int(job.payload["app_id"]))
    if app is None or box is None or not app_gate.is_open(db, app):
        return
    box.read_at = now  # before the work: a failing mailbox waits for its next turn
    db.commit()
    try:
        session = _session(box, opener)
        try:
            new = _read(db, app, box, session, namer or _namer(db, app, now))
        finally:
            session.close()
    except (MailboxError, *DROPPED) as exc:
        db.rollback()
        box.read_status = "failed"
        box.read_error = str(exc)[:500] if isinstance(exc, MailboxError) else STOPPED
        db.commit()
        return
    box.read_status, box.read_error, box.read_new = "ok", "", new
    old = now.date() - timedelta(days=KEEP_DAYS)
    db.execute(delete(DmarcReport).where(DmarcReport.app_id == app.id, DmarcReport.day < old))
    _issues(db, app, box, now)
    db.commit()
