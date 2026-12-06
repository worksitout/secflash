"""Tests for per-channel alert rules in delivery: no rule sends everything as before; the app,
kind and severity filters skip; quiet hours hold alerts and the worker sends them as one bundle
when they end; site down goes through quiet hours and the rate limit; the rate limit holds extras
and bundles them when the window ends (or with the next alert that goes out); tests ignore rules;
a channel disconnected while it held alerts marks them off; and the quiet-hours clock math.

Uses: app.services (alerts, channel_rules, settings), worker.jobs.deliver, worker.main, respx.
Used by: pytest.
"""

import itertools
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, AlertHold, App, ChannelRule, Job
from app.services import channel_rules as rules
from app.services.alerts import ALWAYS_NOW, create_alert
from app.services.projects import default_project
from app.services.settings import set_setting
from worker.jobs.deliver import deliver, deliver_bundle
from worker.main import run_one

NTFY = "https://ntfy.example/rules"
HOOK = "https://hooks.example/rules"
# 23:00 in Zagreb (UTC+2 in summer): inside 22:00 to 07:00 quiet hours.
NIGHT = datetime(2026, 7, 1, 21, 0, tzinfo=UTC)
MORNING = datetime(2026, 7, 2, 5, 30, tzinfo=UTC)  # 07:30 in Zagreb
DEFAULT = {
    "all_apps": True,
    "app_ids": [],
    "kinds": None,
    "min_severity": None,
    "quiet_start": None,
    "quiet_end": None,
    "quiet_tz": None,
    "rate_minutes": 0,
}


def _app(db: Session, name: str) -> App:
    a = App(project_id=default_project(db).id, name=name, url=f"https://{name}.example", host=name)
    db.add(a)
    db.commit()
    return a


def _connect(db: Session) -> None:
    set_setting(db, "ntfy_url", NTFY)
    set_setting(db, "webhook_url", HOOK)
    db.commit()


def _rule(db: Session, channel: str = "ntfy", **changes: Any) -> None:
    rules.save_rule(db, channel, {**DEFAULT, **changes})
    db.commit()


def _alert(
    db: Session, kind: str = "new_critical", app: App | None = None, severity: str | None = None
) -> Alert:
    # Each its own subject: the same alert twice would be folded into one (app.services.alerts).
    number = next(_NUMBER)
    a = create_alert(db, kind, f"{kind} {app.name if app else ''} #{number}".strip(), app=app)
    a.severity = severity
    db.commit()
    return a


_NUMBER = itertools.count(1)


def _bodies(route: respx.Route) -> list[str]:
    return [c.request.content.decode() for c in route.calls]


@pytest.fixture
def ntfy() -> Any:
    with respx.mock(assert_all_called=False) as mock:
        yield (
            mock.post(NTFY).mock(return_value=httpx.Response(200)),
            mock.post(HOOK).mock(return_value=httpx.Response(200)),
        )


def test_no_rules_sends_everything_as_before(db: Session, ntfy: Any) -> None:
    route, hook = ntfy
    _connect(db)
    shop = _app(db, "shop")
    for kind in ("new_critical", "score_dropped", "mcp_approval", "app_up"):
        a = _alert(db, kind, shop, "info")
        assert deliver(db, a.id, now=NIGHT) == {
            "email": "off",
            "ntfy": "sent",
            "telegram": "off",
            "webhook": "sent",
            "slack": "off",
            "discord": "off",
            "teams": "off",
            "matrix": "off",
            "googlechat": "off",
            "pagerduty": "off",
        }
    assert route.call_count == 4 and hook.call_count == 4
    assert db.scalar(select(AlertHold.id)) is None
    assert db.scalar(select(ChannelRule.channel)) is None  # nothing stored for the defaults
    payload = json.loads(hook.calls[0].request.content)
    assert payload["kind"] == "new_critical" and payload["severity"] == "info"


def test_app_kind_and_severity_filters(db: Session, ntfy: Any) -> None:
    route, hook = ntfy
    _connect(db)
    shop, blog = _app(db, "shop"), _app(db, "blog")
    _rule(db, all_apps=False, app_ids=[shop.id])
    assert deliver(db, _alert(db, app=blog).id)["ntfy"] == "skipped"
    assert deliver(db, _alert(db, app=shop).id)["ntfy"] == "sent"
    # An alert not about one app (a server, an MCP approval) passes the app filter.
    assert deliver(db, _alert(db, "mcp_approval").id)["ntfy"] == "sent"
    # The webhook has no rule, so it got every one.
    assert hook.call_count == 3 and route.call_count == 2

    _rule(db, kinds=["app_down", "new_leak"])
    assert deliver(db, _alert(db, "new_critical", shop).id)["ntfy"] == "skipped"
    assert deliver(db, _alert(db, "new_leak", shop).id)["ntfy"] == "sent"

    _rule(db, min_severity="critical")
    assert deliver(db, _alert(db, "issue_came_back", shop, "medium").id)["ntfy"] == "skipped"
    assert deliver(db, _alert(db, "issue_came_back", shop, "critical").id)["ntfy"] == "sent"
    assert deliver(db, _alert(db, "score_dropped", shop, None).id)["ntfy"] == "sent"  # no severity
    _rule(db, min_severity="medium")
    assert deliver(db, _alert(db, "new_script", shop, "info").id)["ntfy"] == "skipped"
    assert deliver(db, _alert(db, "new_script", shop, "medium").id)["ntfy"] == "sent"


def test_alert_severity_comes_from_its_finding(db: Session) -> None:
    from app.services.findings import record_results
    from core.findings import Category, FindingIn, Severity

    shop = _app(db, "shop")
    record_results(db, shop, "x", [])  # not the first run any more
    f = FindingIn(
        check_id="keys.x", category=Category.security, severity=Severity.medium, title="k"
    )
    record_results(db, shop, "x", [f])
    alert = db.scalars(select(Alert).where(Alert.kind == "new_leak")).one()
    assert alert.severity == "medium"


def test_quiet_hours_hold_then_one_bundle(db: Session, ntfy: Any) -> None:
    route, hook = ntfy
    _connect(db)
    shop = _app(db, "shop")
    _rule(db, quiet_start="22:00", quiet_end="07:00", quiet_tz="Europe/Zagreb")
    first, second = _alert(db, "new_critical", shop), _alert(db, "score_dropped", shop)
    for a in (first, second):
        assert deliver(db, a.id, now=NIGHT)["ntfy"] == "held"
    assert route.call_count == 0 and hook.call_count == 2  # the webhook has no quiet hours
    holds = db.scalars(select(AlertHold)).all()
    assert {h.reason for h in holds} == {"quiet"}
    assert holds[0].release_at == datetime(2026, 7, 2, 5, 0, tzinfo=UTC)  # 07:00 in Zagreb
    assert rules.held_counts(db) == {"ntfy": 2}

    # Still night: nothing is queued. Morning: one bundle job, one message.
    assert rules.queue_due_bundles(db, NIGHT + timedelta(hours=2)) == 0
    assert rules.queue_due_bundles(db, MORNING) == 1
    assert rules.queue_due_bundles(db, MORNING) == 0  # already queued
    job = db.scalars(select(Job).where(Job.kind == rules.BUNDLE_JOB)).one()
    assert job.payload == {"channel": "ntfy"}
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr("worker.main.deliver_bundle", lambda d, ch: deliver_bundle(d, ch, now=MORNING))
        while run_one(db):
            pass
    assert route.call_count == 1
    body = _bodies(route)[0]
    assert "2 alerts from quiet hours" in body
    assert "new_critical shop" in body and "score_dropped shop" in body
    assert route.calls[0].request.headers["Tags"] == "bundle"
    for a in (first, second):
        db.refresh(a)
        assert a.delivery["ntfy"] == "sent"
    assert db.scalar(select(AlertHold.id)) is None


def test_site_down_goes_through_quiet_hours_and_the_rate_limit(db: Session, ntfy: Any) -> None:
    route, _ = ntfy
    _connect(db)
    shop = _app(db, "shop")
    _rule(db, quiet_start="22:00", quiet_end="07:00", quiet_tz="Europe/Zagreb", rate_minutes=60)
    held = _alert(db, "score_dropped", shop)
    assert deliver(db, held.id, now=NIGHT)["ntfy"] == "held"
    for i in range(2):
        down = _alert(db, "app_down", shop, "critical")
        assert deliver(db, down.id, now=NIGHT + timedelta(minutes=i))["ntfy"] == "sent"
    assert route.call_count == 2
    assert all("app_down" in b for b in _bodies(route))  # the held alert didn't tag along
    assert rules.held_counts(db) == {"ntfy": 1}
    assert "Site down" in rules.ALWAYS_NOW_TEXT and "app_down" in ALWAYS_NOW


def test_a_critical_detection_never_waits_and_a_lesser_one_does(db: Session, ntfy: Any) -> None:
    route, _ = ntfy
    _connect(db)
    _rule(db, quiet_start="22:00", quiet_end="07:00", quiet_tz="Europe/Zagreb", rate_minutes=60)
    cron = _alert(db, "detection", severity="medium")
    assert deliver(db, cron.id, now=NIGHT)["ntfy"] == "held"
    for i in range(2):
        key = _alert(db, "detection", severity="critical")
        assert deliver(db, key.id, now=NIGHT + timedelta(minutes=i))["ntfy"] == "sent"
    assert route.call_count == 2 and rules.held_counts(db) == {"ntfy": 1}
    assert "critical detections" in rules.ALWAYS_NOW_TEXT
    _rule(db, kinds=["app_down"])  # a channel that doesn't want the kind still gets none
    skipped = _alert(db, "detection", severity="critical")
    assert deliver(db, skipped.id, now=NIGHT)["ntfy"] == "skipped"


def test_rate_limit_bundles_extras_when_the_window_ends(db: Session, ntfy: Any) -> None:
    route, _ = ntfy
    _connect(db)
    shop = _app(db, "shop")
    _rule(db, rate_minutes=10)
    t0 = NIGHT
    assert deliver(db, _alert(db, "new_critical", shop).id, now=t0)["ntfy"] == "sent"
    extras = [_alert(db, "new_script", shop) for _ in range(3)]
    for i, a in enumerate(extras):
        assert deliver(db, a.id, now=t0 + timedelta(minutes=i + 1))["ntfy"] == "held"
    hold = db.scalars(select(AlertHold)).first()
    assert hold is not None and hold.reason == "rate"
    assert hold.release_at == t0 + timedelta(minutes=10)
    assert rules.queue_due_bundles(db, t0 + timedelta(minutes=9)) == 0
    assert rules.queue_due_bundles(db, t0 + timedelta(minutes=10)) == 1
    assert deliver_bundle(db, "ntfy", now=t0 + timedelta(minutes=10)) == 3
    assert route.call_count == 2
    assert _bodies(route)[1].startswith("3 more alerts:")
    # The bundle was a message too: the next alert waits for its own window.
    nxt = _alert(db, "new_leak", shop)
    assert deliver(db, nxt.id, now=t0 + timedelta(minutes=12))["ntfy"] == "held"


def test_held_alerts_join_the_next_alert_once_the_window_is_over(db: Session, ntfy: Any) -> None:
    route, _ = ntfy
    _connect(db)
    shop = _app(db, "shop")
    _rule(db, rate_minutes=5)
    deliver(db, _alert(db, "new_critical", shop).id, now=NIGHT)
    waiting = _alert(db, "new_script", shop)
    assert deliver(db, waiting.id, now=NIGHT + timedelta(minutes=1))["ntfy"] == "held"
    later = _alert(db, "new_leak", shop)
    assert deliver(db, later.id, now=NIGHT + timedelta(minutes=6))["ntfy"] == "sent"
    assert route.call_count == 2
    assert "2 more alerts" in _bodies(route)[1] and "new_script shop" in _bodies(route)[1]
    db.refresh(waiting)
    assert waiting.delivery["ntfy"] == "sent" and db.scalar(select(AlertHold.id)) is None


def test_a_rule_change_frees_held_alerts(db: Session, ntfy: Any) -> None:
    route, _ = ntfy
    _connect(db)
    _rule(db, quiet_start="22:00", quiet_end="07:00", quiet_tz="Europe/Zagreb")
    a = _alert(db, "score_dropped")
    assert deliver(db, a.id, now=NIGHT)["ntfy"] == "held"
    _rule(db)  # back to the default: no quiet hours, stored as no row
    assert db.get(ChannelRule, "ntfy") is None
    assert rules.queue_due_bundles(db, NIGHT) == 1
    assert deliver_bundle(db, "ntfy", now=NIGHT) == 1
    # One held alert goes out as itself, not as a bundle of one.
    assert route.calls[0].request.headers["Tags"] == "score_dropped"


def test_tests_ignore_rules_and_disconnected_channels_drop_holds(db: Session, ntfy: Any) -> None:
    route, _ = ntfy
    _connect(db)
    _rule(db, kinds=[], quiet_start="22:00", quiet_end="07:00", quiet_tz="Europe/Zagreb")
    t = create_alert(db, "test", "Test alert", only_channel="ntfy")
    db.commit()
    assert deliver(db, t.id, only="ntfy", now=NIGHT) == {"ntfy": "sent"}
    everywhere = create_alert(db, "test", "Test alert")
    db.commit()
    assert deliver(db, everywhere.id, now=NIGHT)["ntfy"] == "sent"
    assert route.call_count == 2

    _rule(db, quiet_start="22:00", quiet_end="07:00", quiet_tz="Europe/Zagreb")
    a = _alert(db, "score_dropped")
    assert deliver(db, a.id, now=NIGHT)["ntfy"] == "held"
    set_setting(db, "ntfy_url", "")
    db.commit()
    assert deliver_bundle(db, "ntfy", now=MORNING) == 0
    db.refresh(a)
    assert a.delivery["ntfy"] == "off" and db.scalar(select(AlertHold.id)) is None


def test_a_failed_bundle_keeps_its_holds_for_the_retry(db: Session) -> None:
    _connect(db)
    _rule(db, rate_minutes=5)
    with respx.mock:
        respx.post(NTFY).mock(return_value=httpx.Response(200))
        respx.post(HOOK).mock(return_value=httpx.Response(200))
        deliver(db, _alert(db).id, now=NIGHT)
        deliver(db, _alert(db, "new_script").id, now=NIGHT + timedelta(minutes=1))
        deliver(db, _alert(db, "new_leak").id, now=NIGHT + timedelta(minutes=2))
    with respx.mock:
        respx.post(NTFY).mock(return_value=httpx.Response(503))
        with pytest.raises(RuntimeError):
            deliver_bundle(db, "ntfy", now=NIGHT + timedelta(minutes=6))
    assert rules.held_counts(db) == {"ntfy": 2}


@pytest.mark.parametrize(
    ("start", "end", "local", "until"),
    [
        ("22:00", "07:00", "23:30", "07:00+1"),
        ("22:00", "07:00", "03:00", "07:00"),
        ("22:00", "07:00", "07:00", None),
        ("22:00", "07:00", "12:00", None),
        ("09:00", "17:00", "12:00", "17:00"),
        ("09:00", "17:00", "08:59", None),
        ("09:00", "17:00", "17:00", None),
    ],
)
def test_quiet_hours_clock(start: str, end: str, local: str, until: str | None) -> None:
    rule = rules.default_rule("ntfy")
    rule.quiet_start, rule.quiet_end, rule.quiet_tz = start, end, "UTC"
    h, m = map(int, local.split(":"))
    now = datetime(2026, 3, 10, h, m, tzinfo=UTC)
    got = rules.quiet_until(rule, now)
    if until is None:
        assert got is None
        return
    day = 11 if until.endswith("+1") else 10
    eh, em = map(int, until.removesuffix("+1").split(":"))
    assert got == datetime(2026, 3, day, eh, em, tzinfo=UTC)


def test_rule_checks(db: Session) -> None:
    shop = _app(db, "shop")
    bad: list[tuple[dict[str, Any], str]] = [
        ({"all_apps": False, "app_ids": []}, "at least one app"),
        ({"all_apps": False, "app_ids": [shop.id, 9999]}, "9999"),
        ({"kinds": ["pigeon"]}, "Unknown alert kinds"),
        ({"min_severity": "info"}, "Minimum severity"),
        ({"quiet_start": "22:00"}, "both a start and an end"),
        ({"quiet_start": "25:00", "quiet_end": "07:00"}, "isn't a time"),
        ({"quiet_start": "07:00", "quiet_end": "07:00"}, "same time"),
        ({"quiet_start": "22:00", "quiet_end": "07:00", "quiet_tz": "Mars/Base"}, "time zone"),
        ({"rate_minutes": 5000}, "rate limit"),
    ]
    for changes, words in bad:
        with pytest.raises(rules.RuleInvalid, match=words):
            rules.save_rule(db, "ntfy", {**DEFAULT, **changes})
    with pytest.raises(rules.RuleInvalid, match="Unknown channel"):
        rules.save_rule(db, "pigeon", DEFAULT)
    # Ticking every kind is stored as "every kind that is on", so new kinds are included later.
    rule, changed = rules.save_rule(db, "ntfy", {**DEFAULT, "kinds": list(rules.ALL_KINDS)})
    assert rule.kinds is None and not changed
