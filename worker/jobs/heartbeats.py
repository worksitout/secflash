"""The missed-ping check for heartbeats, from the light worker's housekeeping (every 30 seconds;
the main worker's when no light worker runs). Reads the database only. A heartbeat that turns down
(no ping past its grace, a call to its fail address, or a start with no success within the grace)
alerts once (heartbeat_missed) and is marked down; the first ping after that says it is back
(heartbeat_back). Paused ones and ones with no ping yet never alert. Repeats of the same alert
within a day are counted on the first one by app.services.alerts, so a job that keeps failing
doesn't send a message each time. The state is kept while the kind is switched off, so switching
it on doesn't send old news.

Uses: app.services (alerts, alert_texts, heartbeats), app.models.App. Used by: worker.light,
worker.scheduling (no light worker), tests.
"""

from datetime import datetime

from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, Heartbeat
from app.services import heartbeats as hb
from app.services.alert_texts import Texts, texts
from app.services.alerts import create_alert, enabled_kinds

MISSED = "heartbeat_missed"
BACK = "heartbeat_back"
LINK = "/monitoring/heartbeats"


def _when(t: datetime) -> str:
    return t.strftime("%Y-%m-%d %H:%M UTC")


def _missed_text(words: Texts, h: Heartbeat, st: hb.Status, now: datetime) -> tuple[str, str]:
    grace = hb.span(h.grace_minutes)
    if st.reason == "failed" and h.last_fail_at is not None:
        return words.render(MISSED, "failed", heartbeat=h.name, when=_when(h.last_fail_at))
    if st.reason == "unfinished" and h.last_start_at is not None:
        return words.render(
            MISSED, "unfinished", heartbeat=h.name, when=_when(h.last_start_at), grace=grace
        )
    last = h.last_ping_at
    ago = f"The last one came {hb.span((now - last).total_seconds() / 60)} ago." if last else ""
    return words.render(
        MISSED,
        "no_ping",
        heartbeat=h.name,
        every=hb.span(h.every_minutes),
        grace=grace,
        last_ping=ago,
    )


def check_heartbeats(db: Session, now: datetime | None = None) -> int:
    """Alert for heartbeats that turned down or came back. Returns how many alerts it made."""
    now = now or utcnow()
    on = enabled_kinds(db)
    words = texts(db)
    made = 0
    for h in hb.visible(db):
        st = hb.status(h, now)
        app = db.get(App, h.app_id) if h.app_id else None
        if st.state == "down" and h.down_since is None:
            h.down_since = st.down_at or now
            if MISSED in on:
                title, message = _missed_text(words, h, st, now)
                create_alert(db, MISSED, title, message, app=app, severity="critical", link=LINK)
                made += 1
        elif st.state in ("up", "late") and h.down_since is not None:
            down_for = hb.span((now - h.down_since).total_seconds() / 60)
            h.down_since = None
            if BACK in on and h.last_ping_at is not None:
                title, message = words.render(
                    BACK, heartbeat=h.name, when=_when(h.last_ping_at), down_for=down_for
                )
                create_alert(db, BACK, title, message, app=app, link=LINK)
                made += 1
        elif st.state in ("new", "paused") and h.down_since is not None:
            h.down_since = None  # paused or resumed: nothing to tell
    db.commit()
    return made
