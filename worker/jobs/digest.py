"""Sends the weekly digest (job kind weekly_digest, queued by the worker loop once a week, or by
"Send a test digest now"): builds it once, then emails each person who opted in (a test: only
the person who asked) and posts it once to each other picked channel (ntfy, Telegram, webhook).
Each target that got it is written into the job before the next one is tried, so a retry after a
failure or a restart never sends anyone the same week twice. Channel rules (quiet hours, rate
limits) are for alerts, not for this scheduled message.

Uses: app.services (digest, digest_content, events), app.models, worker.jobs.channels (senders),
worker.jobs.chat_channels, httpx. Used by: worker.main.
"""

import smtplib
from datetime import UTC, datetime
from typing import Any

import httpx
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

from app.models import Job, User
from app.services import digest
from app.services import digest_content as content
from app.services.events import log_event
from worker.jobs.channels import (
    Message,
    send_discord,
    send_mail,
    send_ntfy,
    send_slack,
    send_teams,
    send_telegram,
    send_webhook,
)
from worker.jobs.chat_channels import send_google_chat, send_matrix
from worker.jobs.http_errors import http_error_text


def _targets(db: Session, job: Job, cfg: digest.Config) -> list[tuple[str, str]]:
    """(target id, email address or "") for everyone this run should reach."""
    out: list[tuple[str, str]] = []
    ready = digest.channel_ready(db)
    for ch in cfg.channels:
        if not ready.get(ch):
            continue
        if ch != "email":
            out.append((ch, ""))
            continue
        if job.payload.get("test"):
            user = db.get(User, int(job.payload.get("user_id") or 0))
            people = [user] if user is not None else []
        else:
            people = digest.recipients(db)
        out += [(f"email:{u.id}", u.email) for u in people]
    return out


def _send(
    db: Session, target: str, to: str, d: dict[str, Any], test: bool, c: httpx.Client
) -> None:
    title = content.title(d, test=test)
    if target.startswith("email:"):
        send_mail(db, to, f"[SecFlash] {title}", content.text(d))
        return
    body = content.short_text(d)
    payload = {"kind": "digest", "title": title, "test": test, "text": body, **d}
    msg = Message(title, "digest", body, payload)
    senders = {
        "ntfy": send_ntfy,
        "telegram": send_telegram,
        "webhook": send_webhook,
        "slack": send_slack,
        "discord": send_discord,
        "teams": send_teams,
        "matrix": send_matrix,
        "googlechat": send_google_chat,
    }
    senders[target](db, msg, c)


def run_digest(
    db: Session,
    job: Job,
    *,
    client: httpx.Client | None = None,
    now: datetime | None = None,
    uptime: content.UptimeFn | None = None,
) -> list[str]:
    """Send the digest to every target not yet done. Returns the targets sent in this run; raises
    when one failed (the queue retries the rest)."""
    now = now or datetime.now(UTC)
    test = bool(job.payload.get("test"))
    cfg = digest.get_config(db)
    if not test and not (digest.WEEKLY_DIGEST_ON and cfg.enabled):
        return []  # turned off (or hidden, WEEKLY_DIGEST_ON) after it was queued
    done = set(job.payload.get("done") or [])
    todo = [(t, to) for t, to in _targets(db, job, cfg) if t not in done]
    if not todo:
        return []
    d = content.build(db, now, uptime)
    sent: list[str] = []
    errors: list[str] = []
    own = client is None
    c = client or httpx.Client(timeout=20)
    try:
        for target, to in todo:
            try:
                _send(db, target, to, d, test, c)
            except httpx.HTTPError as exc:
                errors.append(f"{target.split(':')[0]}: {http_error_text(exc)}")
                continue
            except (OSError, smtplib.SMTPException) as exc:
                errors.append(f"{target.split(':')[0]}: {type(exc).__name__}")
                continue
            sent.append(target)
            job.payload = {**job.payload, "done": sorted(done | set(sent))}
            flag_modified(job, "payload")
            db.commit()  # remembered before the next send, so a retry skips it
    finally:
        if own:
            c.close()
    if sent:
        emails = sum(1 for t in sent if t.startswith("email:"))
        others = [t for t in sent if not t.startswith("email:")]
        parts = [f"email to {emails} {'person' if emails == 1 else 'people'}"] if emails else []
        what = ", ".join(parts + others)
        log_event(db, "digest_sent", f"{'Test digest' if test else 'Weekly digest'} sent: {what}")
        if not test:
            digest.record_sent(db, now)
        db.commit()
    if errors:
        raise RuntimeError("; ".join(errors))
    return sent
