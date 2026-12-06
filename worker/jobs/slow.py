"""The "App is slow" alert: an app that still answers, but takes longer than the number set on the
Alerts page, several checks in a row. Reads the response times Gatus already records on every
availability check (no request of its own to the app), once a minute from the worker's
housekeeping, and only while the alert is switched on. Never "down": a check that got no answer or
an error status breaks the run, and Gatus's own alert covers it. One alert when an app turns slow;
the next one only after it answered in time again (CLEAR checks in a row). No "fast again" alert.

Uses: app.services (alerts, alert_texts, alert_topics, app_gate, gatus, settings),
worker.jobs.uptime (endpoint names). Used by: worker.light and worker.scheduling (no light
worker), tests.
"""

import time
from typing import Any

from sqlalchemy.orm import Session

from app.services import alert_topics, app_gate, gatus
from app.services.alert_texts import render
from app.services.alerts import create_alert, enabled_kinds
from app.services.settings import get_setting, set_setting
from worker.jobs.uptime import endpoint_key

ALERT_KIND = "app_slow"
CHECKS = 3  # slow answers in a row before the alert: as many checks as "down" takes
CLEAR = 2  # answers in time in a row before the app can alert again: as "back up" takes
EVERY = 60.0  # seconds between looks; Gatus checks an app once a minute at most
STATE_KEY = "app_slow_now"  # the ids of the apps that are slow now, so each says so once
_last_look = [-EVERY]  # when it last looked, on the monotonic clock


def verdict(results: list[dict[str, Any]], over_ms: int) -> bool | None:
    """True: the last CHECKS checks all answered and each took more than over_ms. False: the last
    CLEAR checks hold no slow answer. None: neither, so whatever the app was, it stays."""

    def slow(r: dict[str, Any]) -> bool:
        return bool(r["success"]) and int(r["response_time_ms"]) > over_ms

    if len(results) >= CHECKS and all(slow(r) for r in results[-CHECKS:]):
        return True
    if len(results) >= CLEAR and not any(slow(r) for r in results[-CLEAR:]):
        return False
    return None


def _slow_now(db: Session) -> set[int]:
    return {int(i) for i in get_setting(db, STATE_KEY).split(",") if i.isdigit()}


def check_slow_apps(db: Session, *, force: bool = False) -> int:
    """Look at every watched app's last checks and alert for the ones that turned slow. Returns
    how many alerts it made. `force` skips the once-a-minute wait (tests)."""
    if not force and time.monotonic() - _last_look[0] < EVERY:
        return 0
    _last_look[0] = time.monotonic()
    before = _slow_now(db)
    if ALERT_KIND not in enabled_kinds(db):
        if before:  # switched off: start clean when it comes back on
            set_setting(db, STATE_KEY, "")
            db.commit()
        return 0
    over_ms = alert_topics.number(db, alert_topics.SLOW_MS)
    apps = [a for a in app_gate.watched_apps(db) if a.url and a.host]
    now_slow = before & {a.id for a in apps}
    made = 0
    for app in apps:
        results = gatus.recent_results(endpoint_key(app.id), CHECKS)
        state = None if results is None else verdict(results, over_ms)
        if state is False:
            now_slow.discard(app.id)
        elif state and results and app.id not in now_slow:
            now_slow.add(app.id)
            times = ", ".join(str(r["response_time_ms"]) for r in results[-CHECKS:])
            title, message = render(
                db, ALERT_KIND, app=app.name, checks=CHECKS, limit=over_ms, times=times
            )
            create_alert(db, ALERT_KIND, title, message, app=app, severity="medium")
            made += 1
    if now_slow != before:
        set_setting(db, STATE_KEY, ",".join(str(i) for i in sorted(now_slow)))
    db.commit()
    return made
