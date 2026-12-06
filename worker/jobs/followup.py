"""Sends a critical alert again when nobody looked at it (job kind alert_repeat, queued by
app.services.alert_followup.queue_due_repeats): the same alert, marked as a repeat ("Sent 4
hours ago and not opened"), to the channels it went to plus the picked second channel. A repeat
is checked again here, so one that was opened while the job waited isn't sent. It ignores the
rate limit and doesn't count as a message for it. The count goes up once a channel took it;
when every channel fails the job retries, and its last try counts anyway, so a broken channel
can't make it loop.

Uses: httpx, app.models.Alert, app.services (alert_followup, alert_texts, events),
worker.jobs.deliver.
Used by: worker.main.
"""

from dataclasses import replace
from datetime import UTC, datetime

import httpx
from sqlalchemy.orm import Session

from app.models import Alert
from app.services import alert_followup as followup
from app.services.alert_texts import DEFAULTS, Texts, texts
from app.services.events import log_event
from worker.jobs.channels import Message
from worker.jobs.deliver import alert_message, try_send


def repeat_message(msg: Message, alert: Alert, now: datetime, words: Texts = DEFAULTS) -> Message:
    """The alert's message, marked as a repeat with how long ago it first went out: the repeat's
    title, and its note above the message as it went out the first time."""
    ago = followup.ago_words(now - (alert.sent_at or alert.at))
    title, note = words.render("repeat", title=msg.title, ago=ago)
    body = f"{note}\n\n{msg.body}" if note else msg.body
    payload = {**msg.payload, "title": title, "text": body, "repeat": (alert.resends or 0) + 1}
    return replace(msg, title=title, body=body, payload=payload)


def resend(
    db: Session,
    alert_id: int,
    *,
    last_try: bool = True,
    client: httpx.Client | None = None,
    now: datetime | None = None,
) -> list[str]:
    """Send one alert again. Returns the channels that took it (empty when it was no longer
    due). Raises when every channel failed and the job has tries left."""
    now = now or datetime.now(UTC)
    alert = db.get(Alert, alert_id, with_for_update=True)
    cfg = followup.get_config(db)
    if alert is None or not followup.repeat_due(db, alert, cfg, now):
        db.commit()
        return []
    targets = followup.repeat_targets(db, alert, cfg, now)
    if not targets:
        db.commit()  # quiet hours began, or the channel went away: the next pass looks again
        return []
    errors: list[str] = []
    sent: list[str] = []
    words = texts(db)
    own = client is None
    c = client or httpx.Client(timeout=20)
    try:
        for channel in targets:
            msg = repeat_message(alert_message(db, alert), alert, now, words)
            if try_send(db, channel, msg, c, errors) == "sent":
                sent.append(channel)
                # The second channel now has it too (a page it opened resolves like any other).
                alert.delivery = {**(alert.delivery or {}), channel: "sent"}
    finally:
        if own:
            c.close()
    if not sent and not last_try:
        db.commit()
        raise RuntimeError("; ".join(errors) or "no channel took the repeat")
    alert.resends = (alert.resends or 0) + 1
    alert.resent_at = now
    log_event(
        db,
        "alert_repeated",
        f"Sent again ({alert.resends} of {followup.REPEAT_MAX}), not opened: {alert.title}",
        app_id=alert.app_id,
        data={"alert_id": alert.id, "channels": sent, "failed": len(errors)},
    )
    db.commit()
    return sent
