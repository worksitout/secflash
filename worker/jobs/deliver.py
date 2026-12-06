"""Delivers alerts to every channel that is set up in Integrations (worker.jobs.channels sends the
message), following each channel's rule (app.services.channel_rules): a channel skips alerts its
rule doesn't want (and, as "muted", those of an app whose alerts are muted) and holds alerts during
its quiet hours or rate-limit window, and those over its daily cap for their kind. Held alerts go
out later as one bundle (job kind deliver_bundle, queued once the channel may send again, or with
the next alert sent); the capped ones as the day's closing summary, counted per kind ("and 40 more
server health alerts on 10 Nov"). Runs as queued jobs so a slow mail server never blocks the
dashboard; failures retry and the outcome is stored on each alert, with when its first message went
out (sent_at). Every message ends with a link into SecFlash (the alert's own page, else its issue,
else the Alerts page); a webhook also gets it as "url". Also sends the account emails
(the link that confirms a new email address) through the same mail server, then forgets the link.
PagerDuty: whatever ends an incident sends a resolve with its key: the back-up alert, or
resolve_page once the alert's issues are all closed (app.services.pages).

Uses: httpx, app.services (alerts, channel_rules, alert_mute, pages, settings),
app.models, worker.jobs (channels, http_errors). Used by: worker.main, worker.jobs.followup.
"""

import smtplib
from collections import Counter
from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, AlertHold, App, Job
from app.services import alert_mute, channel_rules, pages
from app.services.alerts import CHANNELS, DRILL, connected_channels
from app.services.settings import get_setting
from core.config import get_settings
from worker.jobs.channels import (
    PAGERDUTY_URL,
    Message,
    dedup_key,
    send_discord,
    send_email,
    send_mail,
    send_ntfy,
    send_pagerduty,
    send_slack,
    send_teams,
    send_telegram,
    send_webhook,
    sender,
)
from worker.jobs.chat_channels import send_google_chat, send_matrix
from worker.jobs.http_errors import http_error_text

__all__ = [
    "Message",
    "alert_message",
    "bundle_message",
    "deliver",
    "deliver_bundle",
    "resolve_page",
    "send_account_email",
    "send_discord",
    "send_email",
    "send_google_chat",
    "send_mail",
    "send_matrix",
    "send_ntfy",
    "send_pagerduty",
    "send_slack",
    "send_teams",
    "send_telegram",
    "send_webhook",
    "try_send",
]

BUNDLE_LIST = 20  # alerts named one by one in a bundle; the rest are counted
# A channel's delivery states that a retry leaves alone.
DONE = ("sent", "held", "skipped", "muted", pages.RESOLVING, pages.RESOLVED)


def _base() -> str:
    return get_settings().secflash_base_url.rstrip("/")


def _link(alert: Alert) -> str:
    """The dashboard page the message opens: the alert's own page (Monitoring, Threats, a
    server...), else its issue, else the Alerts page."""
    base = _base()
    if alert.link:
        return f"{base}{alert.link}"
    return f"{base}/issues/{alert.finding_id}" if alert.finding_id else f"{base}/alerts"


def _text(alert: Alert, app: App | None) -> str:
    link = _link(alert)
    parts = [alert.title]
    if alert.message:
        parts.append(alert.message)
    if app:
        parts.append(app.url or app.repo or "")
    parts.append(link)
    return "\n\n".join(parts)


def _alert_payload(alert: Alert) -> dict[str, Any]:
    return {
        "id": alert.id,
        "kind": alert.kind,
        "title": alert.title,
        "message": alert.message,
        "severity": alert.severity,
        "app_id": alert.app_id,
        "finding_id": alert.finding_id,
        "at": alert.at.isoformat(),
        "url": _link(alert),
    }


def alert_message(db: Session, alert: Alert) -> Message:
    """The alert as a message."""
    app = db.get(App, alert.app_id) if alert.app_id else None
    body = _text(alert, app)
    payload = _alert_payload(alert)
    return Message(alert.title, alert.kind, body, {**payload, "text": body}, alert.severity)


def _cap_lines(capped: list[Alert]) -> list[str]:
    """What went over a daily cap, counted per kind: "and 40 more server health alerts on 10
    Nov"."""
    if not capped:
        return []
    day = min(a.at for a in capped).astimezone(channel_rules.day_start(capped[0].at).tzinfo)
    on = f"{day.day} {day:%b}"
    kinds = Counter(a.kind.replace("_", " ") for a in capped)
    return [
        f"and {n} more {kind} alert{'s' if n != 1 else ''} on {on}" for kind, n in kinds.items()
    ]


def bundle_message(alerts: list[Alert], reasons: Mapping[int, str]) -> Message:
    """One message for several held alerts: "3 more alerts" with each title, newest last.
    reasons: why each was held, by alert id. Those over a daily cap are counted per kind, not
    listed; when the bundle is nothing else, it is that day's closing summary."""
    n = len(alerts)
    capped = [a for a in alerts if reasons.get(a.id) == channel_rules.CAP]
    listed = [a for a in alerts if reasons.get(a.id) != channel_rules.CAP]
    closing = _cap_lines(capped)
    if not listed and len(closing) == 1:
        title = closing[0][:1].upper() + closing[0][1:]
    elif set(reasons.values()) == {"quiet"}:
        title = f"{n} alerts from quiet hours"
    else:
        title = f"{n} more alerts"
    lines = [f"- {a.title}" for a in listed[:BUNDLE_LIST]]
    if len(listed) > BUNDLE_LIST:
        lines.append(f"...and {len(listed) - BUNDLE_LIST} more")
    lines += [f"- {line}" for line in closing]
    body = "\n\n".join([f"{title}:", "\n".join(lines), f"{_base()}/alerts"])
    payload = {
        "kind": "bundle",
        "title": title,
        "count": n,
        "alerts": [_alert_payload(a) for a in alerts],
        "text": body,
    }
    worst = "critical" if any(a.severity == "critical" for a in alerts) else None
    return Message(title, "bundle", body, payload, worst)


def send_account_email(db: Session, job: Job) -> None:
    """An account email (job kind account_email) to the address in the job. Raises when the mail
    server fails, so the queue retries. Once sent, the job keeps only who it went to."""
    to = str(job.payload.get("to") or "")
    if not to or job.payload.get("sent"):
        return
    if send_mail(db, to, str(job.payload["subject"]), str(job.payload["body"])) == "off":
        raise RuntimeError("email is no longer set up in Integrations")
    job.payload = {"to": to, "sent": True}


def resolve_page(db: Session, alert_id: int, client: httpx.Client | None = None) -> bool:
    """Close the incident an alert opened, now that its issues are all closed (job kind
    pagerduty_resolve). No channel rule holds it back: a resolve wakes nobody. Raises when
    PagerDuty can't be reached, so the queue retries. Returns whether a resolve went out."""
    alert = db.get(Alert, alert_id)
    if alert is None or alert.delivery.get(pages.CHANNEL) != pages.RESOLVING:
        return False
    key = get_setting(db, "pagerduty_key")
    if not key:
        _set_delivery(alert, pages.CHANNEL, "off")  # disconnected while it waited
        db.commit()
        return False
    event = {
        "routing_key": key,
        "dedup_key": dedup_key(alert_message(db, alert)),
        "event_action": "resolve",
    }
    own = client is None
    c = client or httpx.Client(timeout=20)
    try:
        c.post(PAGERDUTY_URL, json=event).raise_for_status()
    finally:
        if own:
            c.close()
    _set_delivery(alert, pages.CHANNEL, pages.RESOLVED)
    db.commit()
    return True


def try_send(db: Session, channel: str, msg: Message, c: httpx.Client, errors: list[str]) -> str:
    try:
        return sender(db, channel, c)(msg)
    except httpx.HTTPError as exc:
        errors.append(f"{channel}: {http_error_text(exc)}")
        return f"error: {type(exc).__name__}"
    except (OSError, smtplib.SMTPException) as exc:
        errors.append(f"{channel}: {exc}")
        return f"error: {type(exc).__name__}"


def _set_delivery(alert: Alert, channel: str, state: str) -> None:
    alert.delivery = {**(alert.delivery or {}), channel: state}


def _went_out(alert: Alert, channel: str, now: datetime) -> None:
    """The alert was sent on this channel; the first time on any channel is its sent_at."""
    _set_delivery(alert, channel, "sent")
    alert.sent_at = alert.sent_at or now


def _held_alerts(db: Session, holds: list[AlertHold]) -> list[Alert]:
    ids = [h.alert_id for h in holds]
    found = {a.id: a for a in db.scalars(select(Alert).where(Alert.id.in_(ids)))}
    return [found[i] for i in ids if i in found]


def _drop_muted(db: Session, alerts: list[Alert], channel: str, now: datetime) -> list[Alert]:
    """Held alerts whose app was muted while they waited don't go out: marked "muted" here,
    their holds are dropped with the rest once the bundle is sent."""
    kept = []
    for a in alerts:
        app = db.get(App, a.app_id) if a.app_id is not None else None
        if alert_mute.mutes(app, a.kind, now):
            _set_delivery(a, channel, "muted")
        else:
            kept.append(a)
    return kept


def _waiting_to_join(db: Session, alert: Alert, channel: str, now: datetime) -> list[AlertHold]:
    """Alerts this channel held back that go out with this one, as one message: only when the
    channel is open again (not for a site-down alert sent through quiet hours, nor a test alert,
    which goes out by itself)."""
    if alert.kind in ("test", DRILL):
        return []
    if channel_rules.blocked_until(channel_rules.rule_of(db, channel), now) is not None:
        return []
    return channel_rules.holds_of(db, channel, now)


def deliver(
    db: Session,
    alert_id: int,
    client: httpx.Client | None = None,
    only: str | None = None,
    now: datetime | None = None,
) -> dict[str, str]:
    """Send one alert to every channel that is set up (each following its rule), or to `only`
    that one (a test, which no rule holds back)."""
    alert = db.get(Alert, alert_id)
    if alert is None:
        return {}
    now = now or datetime.now(UTC)
    connected = connected_channels(db)
    result: dict[str, str] = dict(alert.delivery or {})
    errors: list[str] = []
    own = client is None
    c = client or httpx.Client(timeout=20)
    try:
        for channel in CHANNELS:
            if only is not None and channel != only:
                continue
            if result.get(channel) in DONE:
                continue  # don't resend on retry, undo a hold or reopen a resolved incident
            if not connected[channel]:
                result[channel] = "off"
                continue
            decision = channel_rules.SEND if only else channel_rules.decide(db, alert, channel, now)
            if decision.action == "skip":
                result[channel] = "muted" if decision.reason == "muted" else "skipped"
                continue
            if decision.action == "hold":
                channel_rules.hold(db, alert, channel, decision)
                result[channel] = "held"
                continue
            waiting = [] if only else _waiting_to_join(db, alert, channel, now)
            held = _drop_muted(db, _held_alerts(db, waiting), channel, now)
            reasons = {h.alert_id: h.reason for h in waiting}
            msg = alert_message(db, alert)
            if only == "pagerduty" and alert.kind == "test":
                # A test aimed at PagerDuty must page, or a wrong key is never noticed. A test
                # sent to every channel (or over MCP without a channel) still pages nobody.
                msg = replace(msg, severity="critical")
            if held:
                msg = bundle_message([*held, alert], reasons)
            result[channel] = try_send(db, channel, msg, c, errors)
            if result[channel] == "sent":
                channel_rules.mark_sent(db, channel, now)
                alert.sent_at = alert.sent_at or now
                for a in held:
                    _went_out(a, channel, now)
                channel_rules.drop_holds(db, waiting)
    finally:
        if own:
            c.close()
    alert.delivery = result
    db.commit()
    if errors:
        raise RuntimeError("; ".join(errors))
    return result


def deliver_bundle(
    db: Session, channel: str, client: httpx.Client | None = None, now: datetime | None = None
) -> int:
    """Send everything a channel held back as one message (job kind deliver_bundle), once its
    quiet hours or rate-limit window are over. Returns how many alerts went out."""
    now = now or datetime.now(UTC)
    rule = channel_rules.rule_of(db, channel, lock=True)
    holds = channel_rules.holds_of(db, channel, now)
    if not holds:
        db.commit()
        return 0
    alerts = _drop_muted(db, _held_alerts(db, holds), channel, now)
    if not alerts:  # every held alert's app was muted while it waited
        channel_rules.drop_holds(db, holds)
        db.commit()
        return 0
    if not connected_channels(db).get(channel):
        for a in alerts:
            _set_delivery(a, channel, "off")  # disconnected while it waited
        channel_rules.drop_holds(db, holds)
        db.commit()
        return 0
    if channel_rules.blocked_until(rule, now) is not None:
        db.commit()  # the rule changed since this was queued: keep waiting
        return 0
    reasons = {h.alert_id: h.reason for h in holds}
    alone = len(alerts) == 1 and reasons.get(alerts[0].id) != channel_rules.CAP
    msg = alert_message(db, alerts[0]) if alone else bundle_message(alerts, reasons)
    errors: list[str] = []
    own = client is None
    c = client or httpx.Client(timeout=20)
    try:
        state = try_send(db, channel, msg, c, errors)
    finally:
        if own:
            c.close()
    if state != "sent":
        db.commit()
        raise RuntimeError("; ".join(errors) or f"{channel} is no longer set up")
    for a in alerts:
        _went_out(a, channel, now)
    channel_rules.drop_holds(db, holds)
    channel_rules.mark_sent(db, channel, now)
    db.commit()
    return len(alerts)
