"""DMARC reports for one app: checks and saves the report mailbox an admin typed (IMAP over TLS;
the password encrypted with the install's key, kept when left out, never given back or logged),
queues Test the connection, and sums up the stored report rows for the Email and domain page:
figures, messages per day, who sends mail as the domain, and which mail providers reported.
Uses: app.models, app.security.crypto, core.targets (check_hostname, no DNS here),
core.dmarc_senders, worker.queue, worker.jobs.dmarc.imap (folder_ok).
Used by: app.routes.dmarc, worker.jobs.dmarc.run.
"""

from collections import Counter
from datetime import date, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, DmarcMailbox, DmarcRecord, DmarcReport, Job
from app.security.crypto import decrypt, encrypt
from core.dmarc_senders import senders
from core.targets import TargetBlocked, check_hostname
from worker.jobs.dmarc.imap import folder_ok
from worker.queue import enqueue

READ_KIND = "dmarc_read"
TEST_KIND = "dmarc_test"
EVERY = (0, 1, 6, 24)  # hours between reads; 0 is off
RANGES = (7, 30, 90)
MAX_SECRET = 1024
MAX_SENDERS = 50
LIVE = ("queued", "running")


class MailboxInvalid(ValueError):
    """What an admin typed can't be saved; the message says why."""


def _line(value: Any, what: str, limit: int) -> str:
    text = str(value or "").strip()
    if len(text) > limit or any(ord(c) < 32 or ord(c) == 127 for c in text):
        raise MailboxInvalid(f"{what} must be one line, at most {limit} characters.")
    return text


def row_for(db: Session, app_id: int) -> DmarcMailbox | None:
    return db.get(DmarcMailbox, app_id)


def password(row: DmarcMailbox) -> str:
    """The decrypted password for the worker; "" when none is saved or the install's key
    changed (the admin types it again)."""
    if not row.password_enc:
        return ""
    try:
        return decrypt(row.password_enc)
    except ValueError:
        return ""


def store(db: Session, app: App, body: dict[str, Any]) -> DmarcMailbox:
    """Check and save the mailbox. A password left out (None) is kept."""
    host = _line(body.get("host"), "The IMAP server", 255).lower().rstrip(".")
    if not host:
        raise MailboxInvalid("Give the IMAP server's name, for example imap.example.com.")
    try:
        check_hostname(host)
    except TargetBlocked as exc:
        raise MailboxInvalid(f"SecFlash can't connect to that server: {exc}.") from exc
    port = int(body.get("port") or 993)
    if not 1 <= port <= 65535:
        raise MailboxInvalid("The port is a number from 1 to 65535, usually 993.")
    user = _line(body.get("username"), "The user name", 255)
    if not user:
        raise MailboxInvalid("Give the mailbox's user name.")
    folder = _line(body.get("folder") or "INBOX", "The folder", 200)
    if not folder_ok(folder):
        raise MailboxInvalid("The folder name can use plain letters, digits and signs only.")
    every = int(body.get("every_hours", 1))
    if every not in EVERY:
        raise MailboxInvalid("Read it every hour, every 6 hours, once a day, or never.")
    row = row_for(db, app.id)
    new_password = body.get("password")
    if new_password is not None:
        new_password = _line(new_password, "The password", MAX_SECRET)
    if row is None:
        if not new_password:
            raise MailboxInvalid("Give the mailbox's password.")
        row = DmarcMailbox(app_id=app.id)
        db.add(row)
    elif new_password == "":
        raise MailboxInvalid("Give the mailbox's password, or leave it as it is.")
    place = (host, port, user, folder)
    if (row.host, row.port, row.username, row.folder) != place:
        # Another mailbox or folder: its mail numbers start over, and the last test said nothing
        # about it.
        row.uid_validity = row.last_uid = 0
        row.test_status, row.test_at, row.test_message = None, None, ""
        row.read_status, row.read_error = None, ""
    row.host, row.port, row.username, row.folder = place
    if new_password:
        row.password_enc = encrypt(new_password)
        row.test_status, row.test_at, row.test_message = None, None, ""
    row.every_hours = every
    row.move_done = bool(body.get("move_done", False))
    row.alert_unknown = bool(body.get("alert_unknown", True))
    db.flush()
    return row


def remove(db: Session, app_id: int) -> bool:
    row = row_for(db, app_id)
    if row is None:
        return False
    db.delete(row)
    db.flush()
    return True


def _iso(value: Any) -> str | None:
    return value.isoformat() if value is not None else None


def shown(row: DmarcMailbox | None) -> dict[str, Any] | None:
    """The mailbox as the settings get it: everything but the password, which is only "set"."""
    if row is None:
        return None
    return {
        "host": row.host,
        "port": row.port,
        "username": row.username,
        "password_set": bool(row.password_enc),
        "folder": row.folder,
        "every_hours": row.every_hours,
        "move_done": row.move_done,
        "alert_unknown": row.alert_unknown,
        "read_at": _iso(row.read_at),
        "read_status": row.read_status,
        "read_error": row.read_error,
        "read_new": row.read_new,
        "test_status": row.test_status,
        "test_at": _iso(row.test_at),
        "test_message": row.test_message,
    }


def queue_test(db: Session, row: DmarcMailbox) -> None:
    """Test the connection runs as a job; the settings poll for its result."""
    waiting = select(Job.id).where(
        Job.kind == TEST_KIND,
        Job.status.in_(LIVE),
        Job.payload["app_id"].as_integer() == row.app_id,
    )
    if db.scalar(waiting.limit(1)) is None:
        enqueue(db, TEST_KIND, {"app_id": row.app_id}, max_attempts=1)
    row.test_status, row.test_at, row.test_message = "queued", utcnow(), ""
    db.flush()


def _day_list(start: date, end: date) -> list[date]:
    return [start + timedelta(days=i) for i in range((end - start).days + 1)]


def results(db: Session, app: App, days: int, *, today: date | None = None) -> dict[str, Any]:
    """What the Email and domain page shows for the last `days` days."""
    end = today or utcnow().date()
    start = end - timedelta(days=days - 1)
    rows = list(
        db.scalars(
            select(DmarcRecord).where(DmarcRecord.app_id == app.id, DmarcRecord.day >= start)
        )
    )
    in_range = select(DmarcReport).where(DmarcReport.app_id == app.id, DmarcReport.day >= start)
    reports = list(db.scalars(in_range))
    domains = Counter(r.domain for r in reports)
    reporters = Counter(r.org for r in reports)
    per_day: dict[date, list[int]] = {d: [0, 0] for d in _day_list(start, end)}
    for r in rows:
        slot = per_day.get(r.day)
        if slot is not None:
            slot[0 if (r.spf_aligned or r.dkim_aligned) else 1] += r.count
    found = senders(rows)
    mailbox = row_for(db, app.id)
    total = sum(s.messages for s in found)
    passed = sum(s.passed for s in found)
    ever = db.scalar(select(func.count(DmarcReport.id)).where(DmarcReport.app_id == app.id))
    return {
        "days": days,
        "domain": domains.most_common(1)[0][0] if domains else "",
        "mailbox": None
        if mailbox is None
        else {
            "host": mailbox.host,
            "folder": mailbox.folder,
            "read_at": _iso(mailbox.read_at),
            "read_status": mailbox.read_status,
            "read_error": mailbox.read_error,
        },
        "reports_ever": ever or 0,
        "reports": len(reports),
        "providers": len(reporters),
        "messages": total,
        "passed": passed,
        "failed": total - passed,
        "known": sum(1 for s in found if s.known),
        "unknown": sum(1 for s in found if not s.known),
        "daily": [
            {"day": d.isoformat(), "passed": p, "failed": f} for d, (p, f) in per_day.items()
        ],
        "senders": [
            {
                "name": s.name,
                "known": s.known,
                "service": s.key.startswith("service:"),
                "where": s.where,
                "addresses": len(s.addresses),
                "country": s.country,
                "messages": s.messages,
                "passed": s.passed,
                "spf_aligned": s.spf_aligned,
                "dkim_aligned": s.dkim_aligned,
                "failed": s.failed,
                "forwarded": s.forwarded,
                "quarantined": s.quarantined,
                "rejected": s.rejected,
                "delivered": s.delivered,
                "first_failed": _iso(s.first_failed),
                "last_failed": _iso(s.last_failed),
            }
            for s in found[:MAX_SENDERS]
        ],
        "reporters": [{"org": org, "reports": n} for org, n in reporters.most_common()],
    }
