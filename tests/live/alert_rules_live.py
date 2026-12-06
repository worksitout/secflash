"""Live run of the alert rule tests (the alert rules group) on a real install:
sets each rule, fires alerts into the connected channels, reads how each was delivered, and puts
every rule, the mute and the disk number back. Not collected by pytest. Run it in the api container:
  docker compose exec -T api python - < tests/live/alert_rules_live.py
Uses: app.services (alerts, channel_rules, alert_mute, settings), worker.queue. Used by: a person.
"""

import time
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy import func, select

from app.db import get_sessionmaker
from app.models import Alert, AlertHold, App, ChannelRule, Scan, Server
from app.services import alert_mute
from app.services import channel_rules as rules
from app.services.alerts import (
    check_score_drop,
    connected_channels,
    create_alert,
    enabled_kinds,
)
from app.services.settings import get_setting, set_setting
from worker.queue import enqueue

db = get_sessionmaker()()
app = db.scalars(select(App).where(App.parent_id.is_(None)).order_by(App.id)).first()
assert app is not None, "add an app first"
last = db.scalars(select(Alert).order_by(Alert.id.desc()).limit(1)).first()
connected = [c for c, on in connected_channels(db).items() if on]
working = [c for c in connected if last is None or (last.delivery or {}).get(c) == "sent"]
assert len(working) >= 2, f"two working channels are needed, found {working}"
A, B = working[0], working[1]
DEFAULT = rules.current_values(rules.default_rule(A))
saved = {c: rules.current_values(rules.rule_of(db, c)) for c in (A, B)}
assert not app.alerts_muted, "the app is muted; turn the mute off first"
results: list[tuple[str, bool, str]] = []
stamp = datetime.now().strftime("%H:%M:%S")
disk_old = get_setting(db, "alert_disk_pct")


def rule(channel: str, **fields: object) -> None:
    rules.save_rule(db, channel, {**DEFAULT, **fields})
    db.commit()


def fire(kind: str, title: str, severity: str | None = "medium") -> Alert:
    a = create_alert(db, kind, f"Test {stamp}: {title}", "Rule test.", app=app, severity=severity)
    db.commit()
    time.sleep(2)
    return a


def state(alert: Alert, channel: str, want: str | None = None, timeout: int = 60) -> str:
    """The alert's delivery on one channel, waiting until it is set (or equals `want`)."""
    end = time.time() + timeout
    while True:
        db.expire_all()
        got = str((db.get(Alert, alert.id).delivery or {}).get(channel, ""))
        if (got == want if want else got) or time.time() > end:
            return got
        time.sleep(3)


def check(test: str, what: str, got: object, want: object) -> None:
    results.append(
        (test, got == want, f"{what}: {got}" + ("" if got == want else f" (want {want})"))
    )


try:
    # RU-1: a severity floor on one channel.
    rule(B, min_severity="critical")
    medium, critical = (
        fire("issue_came_back", "medium issue"),
        fire("new_critical", "critical issue", "critical"),
    )
    check("RU-1", f"{B} medium", state(medium, B), "skipped")
    check("RU-1", f"{B} critical", state(critical, B), "sent")
    check("RU-1", f"{A} medium", state(medium, A), "sent")
    rule(B)

    # RU-3: only two kinds on one channel.
    rule(A, kinds=["app_down", "new_critical"])
    drop = fire("score_dropped", "score dropped", None)
    check("RU-3", f"{A} other kind", state(drop, A), "skipped")
    check("RU-3", f"{B} other kind", state(drop, B), "sent")
    rule(A)

    # RU-4: quiet hours that cover now; App down goes through, the rest waits for the end.
    tz = rules.server_tz_name()
    local = datetime.now(ZoneInfo(tz))
    start, end = local - timedelta(hours=1), local + timedelta(hours=1)
    rule(A, quiet_start=f"{start:%H:%M}", quiet_end=f"{end:%H:%M}", quiet_tz=tz)
    quiet, down = (
        fire("issue_worse", "held by quiet hours"),
        fire("app_down", "app down in quiet hours", "critical"),
    )
    check("RU-4", f"{A} medium in quiet hours", state(quiet, A), "held")
    check("RU-4", f"{A} app down in quiet hours", state(down, A), "sent")
    rule(A)
    check("RU-4", f"{A} medium after quiet hours", state(quiet, A, "sent", 120), "sent")

    # RU-5: a rate limit (one minute here; the test list says five, the mechanism is the same).
    rule(A, rate_minutes=1)
    three = [fire("ssl_expiring", f"rate limit {n}") for n in (1, 2, 3)]
    check("RU-5", f"{A} first three", [state(a, A) for a in three], ["sent", "held", "held"])
    check(
        "RU-5",
        f"{A} after the minute",
        [state(a, A, "sent", 150) for a in three[1:]],
        ["sent", "sent"],
    )
    rule(A)

    # RU-6: the daily cap of ten per kind. The two over the cap stay held for the day-end summary.
    kind = "domain_expiring"
    already = rules.sent_today(db, Alert(id=0, kind=kind), A, datetime.now(UTC))
    many = [fire(kind, f"daily cap {n}") for n in range(1, rules.DAILY_CAP + 3 - already)]
    got = [state(a, A) for a in many]
    check("RU-6", f"{A} sent before the cap", got.count("sent"), rules.DAILY_CAP - already)
    check("RU-6", f"{A} held over the cap", got.count("held"), 2)
    caps = db.scalar(
        select(func.count())
        .select_from(AlertHold)
        .where(AlertHold.reason == rules.CAP, AlertHold.channel == A)
    )
    check("RU-6", f"{A} holds waiting for the day's end", caps, 2)

    # RU-7: a muted app. Nothing for the medium one; App down still arrives.
    alert_mute.apply(db, app, "forever", mute_down=False, actor="system", by="live alert test")
    db.commit()
    muted, down = (
        fire("issue_came_back", "muted app"),
        fire("app_down", "muted app is down", "critical"),
    )
    check("RU-7", f"{A} medium while muted", state(muted, A), "muted")
    check("RU-7", f"{B} medium while muted", state(muted, B), "muted")
    check("RU-7", f"{A} app down while muted", state(down, A), "sent")
    alert_mute.apply(db, app, "off", actor="system", by="live alert test")
    db.commit()

    # RU-8: a kind that is switched off makes no alert at all.
    if "score_dropped" not in enabled_kinds(db):
        scan = db.scalars(
            select(Scan).where(Scan.app_id == app.id).order_by(Scan.id.desc())
        ).first()
        before, count = app.score_snapshot, db.scalar(select(func.count()).select_from(Alert))
        app.score_snapshot = {k: 100 for k in ("security", "email", "re_exposure", "speed")}
        made = check_score_drop(db, app, scan) if scan else None
        app.score_snapshot = before
        db.commit()
        check("RU-8", "alert made with Score dropped off", made, None)
        check(
            "RU-8",
            "new rows on the Alerts page",
            db.scalar(select(func.count()).select_from(Alert)) - count,
            0,
        )

    # RU-9: a reset rule is stored as no rule.
    check("RU-9", f"{A} saved rule after reset", db.get(ChannelRule, A), None)

    # RU-10: the disk number. At 50 the health check alerts; back at the old number it doesn't.
    server = db.scalars(select(Server).where(Server.is_local.is_(True))).first()
    if server is not None:
        mark = db.scalar(select(func.max(Alert.id)))

        def health(pct: str) -> list[str]:
            set_setting(db, "alert_disk_pct", pct)
            job = enqueue(db, "server_health", {"server_id": server.id}, max_attempts=1)
            db.commit()
            end = time.time() + 120
            while time.time() < end:
                db.expire_all()
                if job.status not in ("queued", "running"):
                    break
                time.sleep(3)
            new = select(Alert.title).where(Alert.id > mark, Alert.kind == "server_health")
            return [t for t in db.scalars(new) if "isk" in t]

        at_50 = health("50")
        check("RU-10", "disk alerts at 50", len(at_50), 1)
        check("RU-10", "disk alerts with the old number back", len(health(disk_old)), len(at_50))
        results.append(("RU-10", True, f"title: {at_50[0] if at_50 else 'none'}"))
finally:
    db.rollback()
    for channel, values in saved.items():
        rules.save_rule(db, channel, values)
    set_setting(db, "alert_disk_pct", disk_old)
    if app.alerts_muted:
        alert_mute.apply(db, app, "off", actor="system", by="live alert test")
    db.commit()

print(f"channels: A={A} B={B} (connected: {connected})")
for test, ok, detail in results:
    print(f"{'PASS' if ok else 'FAIL'}  {test:6} {detail}")
print(f"{sum(ok for _, ok, _ in results)} of {len(results)} checks passed")
