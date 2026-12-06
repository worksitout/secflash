"""Tests for the alerts that are off until ticked: off on a new install and on one that saved its
switches before they existed, an app that stays slow (three checks in a row, never "down", once
per slow stretch), a busy processor (the 15-minute load average against the processor count) and
new medium issues (one alert per check run, quiet on a first scan, never a second alert for a
kind with its own).

Uses: app.services (alert_topics, alerts, findings, gatus), worker.jobs (slow, server.machine),
tests helpers (test_alerts, test_server_health, test_uptime). Used by: pytest.
"""

from typing import Any

import pytest
from sqlalchemy.orm import Session

from app.models import Alert
from app.services import alert_topics as topics
from app.services import gatus
from app.services.alerts import ALL_KINDS, enabled_kinds
from app.services.findings import record_results
from app.services.settings import get_setting, set_setting
from core.findings import Severity
from tests.test_alerts import _app as _plain_app
from tests.test_alerts import _f, _scan
from tests.test_server_health import _health_run, _server, _set_health
from tests.test_uptime import _app as _watched_app
from worker.jobs import slow
from worker.jobs.server import machine

NEW = {"app_slow", "new_medium", "server_cpu", "threat_other", "threat_server"}
# What an install had before these existed.
OLD_KINDS = [k for k in ALL_KINDS if k not in ("app_slow", "new_medium")]


@pytest.fixture(autouse=True)
def _every_alert_kind_on() -> None:
    """Here the real defaults count (tests/conftest.py switches most kinds on elsewhere)."""


def _switch_on(db: Session, *ids: str, numbers: dict[str, int] | None = None) -> None:
    topics.save(db, topics.topics_on(db) | set(ids), numbers or {})
    db.commit()


def _kinds(db: Session) -> list[str]:
    return sorted(a.kind for a in db.query(Alert).all())


def test_the_new_alerts_are_off_on_a_new_install(db: Session) -> None:
    assert not topics.topics_on(db) & NEW
    rows = {t["id"]: t for g in topics.overview(db)["groups"] for t in g["topics"]}
    assert not any(rows[i]["on"] or rows[i]["default_on"] for i in NEW)
    assert rows["app_slow"]["number"]["value"] == 2000
    assert rows["server_cpu"]["number"]["value"] == 90


@pytest.mark.parametrize("parts_off", ["", "server_memory", "server_disk,server_memory"])
def test_they_are_off_on_an_install_that_saved_its_switches_before(
    db: Session, parts_off: str
) -> None:
    set_setting(db, "alerts_enabled", ",".join(OLD_KINDS))
    set_setting(db, "alerts_parts_off", parts_off)
    on = topics.topics_on(db)
    assert not on & NEW
    # What was on stays on. With every old part of a kind off, the kind wins, but never the new.
    assert {"threat_exploited", "threat_critical", "app_down"} <= on
    assert "server_disk" in on and ("server_memory" in on) == (parts_off != "server_memory")


def test_ticking_a_new_part_keeps_it_and_the_others_as_they_were(db: Session) -> None:
    before = topics.topics_on(db)
    _switch_on(db, "server_cpu", "threat_server", numbers={"alert_cpu_pct": 75})
    assert topics.topics_on(db) == before | {"server_cpu", "threat_server"}
    assert topics.number(db, topics.CPU) == 75
    assert get_setting(db, topics.PARTS_ON_KEY) == "server_cpu,threat_server"
    topics.save(db, topics.topics_on(db) - {"server_cpu"}, {})
    assert "server_cpu" not in topics.topics_on(db)
    # Only the new part on: the kind is on and the old parts stay off.
    topics.save(db, (topics.topics_on(db) - {"server_disk", "server_memory"}) | {"server_cpu"}, {})
    assert "server_health" in enabled_kinds(db)
    assert topics.topics_on(db) & topics.PARTS >= {"server_cpu"}
    assert not topics.topics_on(db) & {"server_disk", "server_memory"}


# --- App is slow ---


def _checks(*times: int | None) -> list[dict[str, Any]]:
    """Gatus results, oldest first; None is a check that got no answer."""
    return [{"success": t is not None, "response_time_ms": t or 10000} for t in times]


def test_the_verdict_needs_three_slow_answers_in_a_row() -> None:
    assert slow.verdict(_checks(2500, 2600, 2700), 2000) is True
    assert slow.verdict(_checks(300, 2600, 2700), 2000) is None  # two slow: not yet
    assert slow.verdict(_checks(2600, 2700), 2000) is None  # too few checks to say
    assert slow.verdict(_checks(2500, 2600, 2000), 2000) is None  # at the number is not over it
    assert slow.verdict(_checks(2500, 300, 250), 2000) is False
    # No answer is "down", which has its own alert: it breaks the run and is never "slow".
    assert slow.verdict(_checks(2500, 2600, None), 2000) is None
    assert slow.verdict(_checks(2500, None, None), 2000) is False


def _look(db: Session, monkeypatch: pytest.MonkeyPatch, *times: int | None) -> int:
    monkeypatch.setattr(gatus, "recent_results", lambda key, count, client=None: _checks(*times))
    return slow.check_slow_apps(db, force=True)


def test_a_slow_app_alerts_once_and_again_only_after_answering_in_time(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = _watched_app(db)
    assert _look(db, monkeypatch, 2500, 2600, 2700) == 0  # off: nothing, and Gatus isn't asked
    assert _kinds(db) == []
    _switch_on(db, "app_slow")
    assert _look(db, monkeypatch, 300, 2600, 2700) == 0  # one slow answer, then two: quiet
    assert _look(db, monkeypatch, 2600, 2700, 2800) == 1
    (alert,) = db.query(Alert).all()
    assert alert.kind == "app_slow" and alert.app_id == app.id and alert.severity == "medium"
    assert alert.title == "example.com: slow to answer"
    assert "over 2000 ms: 2600, 2700, 2800 ms" in alert.message and "not counted as down" in (
        alert.message
    )
    assert _look(db, monkeypatch, 2700, 2800, 2900) == 0  # still slow: said once
    assert _look(db, monkeypatch, 2800, 2900, 400) == 0  # one answer in time: not over yet
    assert _look(db, monkeypatch, 2900, 400, 350) == 0  # answered in time twice: over
    assert _look(db, monkeypatch, 2500, 2600, 2700) == 1  # slow again the same day
    (alert,) = db.query(Alert).all()  # the same alert, counted
    assert alert.repeats == 2
    assert "app_down" not in _kinds(db)


def test_slow_follows_the_number_and_waits_between_looks(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _watched_app(db)
    _switch_on(db, "app_slow", numbers={"alert_slow_ms": 3000})
    assert _look(db, monkeypatch, 2500, 2600, 2700) == 0  # under the saved number
    monkeypatch.setattr(gatus, "recent_results", lambda *a, **k: _checks(3100, 3200, 3300))
    monkeypatch.setattr(slow, "_last_look", [slow.time.monotonic()])
    assert slow.check_slow_apps(db) == 0  # looked less than a minute ago
    monkeypatch.setattr(slow, "_last_look", [-1000.0])
    assert slow.check_slow_apps(db) == 1
    # Gatus can't be reached: nothing to judge, and the app stays as it was.
    monkeypatch.setattr(gatus, "recent_results", lambda *a, **k: None)
    assert slow.check_slow_apps(db, force=True) == 0
    assert get_setting(db, slow.STATE_KEY) != ""


def test_recent_results_reads_gatus_durations(monkeypatch: pytest.MonkeyPatch) -> None:
    import httpx

    def answer(request: httpx.Request) -> httpx.Response:
        assert request.url.params["pageSize"] == "3"
        results = [{"success": True, "duration": 2_400_000_000}, {"success": False}]
        return httpx.Response(200, json={"results": results})

    with httpx.Client(transport=httpx.MockTransport(answer)) as client:
        got = gatus.recent_results("apps_app-1", 3, client)
    assert got == [
        {"success": True, "response_time_ms": 2400},
        {"success": False, "response_time_ms": 0},
    ]
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404))) as client:
        assert gatus.recent_results("apps_app-1", 3, client) is None


# --- CPU load ---


def _load(fifteen: float, cpus: int = 4, one: float = 0.2) -> dict[str, Any]:
    return {"one": one, "five": one, "fifteen": fifteen, "cpus": cpus}


def test_the_processor_reading_is_the_15_minute_load_over_the_processor_count() -> None:
    assert machine.cpu_finding({"load": _load(3.5)}, "box") is None  # 88%
    found = machine.cpu_finding({"load": _load(3.6)}, "box")
    assert found is not None and found.check_id == "server.cpu_busy"
    assert found.title == "CPU load at 90% for 15 minutes"
    # A spike shows in the one-minute average only.
    assert machine.cpu_finding({"load": _load(0.4, one=9.0)}, "box") is None
    assert machine.cpu_finding({"load": _load(1.6, cpus=2)}, "box", 75) is not None
    assert (
        machine.cpu_finding({}, "box") is None and machine.cpu_finding({"load": None}, "b") is None
    )
    # An audit never makes an issue of it.
    raw = {"health": {"load": _load(9.0), "disks": [], "memory": {"used_pct": 10}}}
    findings, _ = machine.findings_from_inventory(raw, "box")
    assert "server.cpu_busy" not in [f.check_id for f in findings]


def test_a_busy_processor_alerts_once_when_switched_on(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = _server(db)
    _set_health(monkeypatch, load=_load(7.9))
    _health_run(db, server)
    assert _kinds(db) == []  # off by default
    _switch_on(db, "server_cpu")
    _health_run(db, server)
    _health_run(db, server)
    (alert,) = db.query(Alert).all()
    assert alert.kind == "server_health" and alert.severity == "medium"
    assert alert.title == "CPU load on box: 198% for 15 minutes"
    _set_health(monkeypatch, load=_load(3.0))  # 75%: under the number
    _health_run(db, server)
    assert "server.cpu_busy" not in server.health["alerted"]
    _switch_on(db, numbers={"alert_cpu_pct": 70})
    _health_run(db, server)
    assert [a.title for a in db.query(Alert).order_by(Alert.id)] == [
        "CPU load on box: 198% for 15 minutes",
        "CPU load on box: 75% for 15 minutes",
    ]


# --- New medium issue ---


def test_new_medium_issues_are_one_alert_per_check_run(db: Session) -> None:
    app = _plain_app(db)
    found = [_f(f"headers.m{i}", Severity.medium) for i in range(7)]
    record_results(db, app, "x", found[:1], scan=_scan(db, app, "schedule"))
    assert _kinds(db) == []  # off by default
    _switch_on(db, "new_medium")
    extra = [
        _f("exposed.env"),
        _f("keys.aws-access-token", Severity.medium),
        _f("scripts.new_third_party", Severity.medium),
        _f("headers.note", Severity.info),
    ]
    record_results(db, app, "x", found + extra, scan=_scan(db, app, "schedule"))
    # The leaked key has its own alert; the new script's own switch is off, so it stays quiet.
    assert _kinds(db) == ["new_critical", "new_leak", "new_medium"]
    alert = db.query(Alert).filter_by(kind="new_medium").one()
    assert alert.title == "shop: 6 new medium issues" and alert.severity == "medium"
    assert alert.message == "; ".join(f"headers.m{i}" for i in range(1, 6))
    assert len(alert.finding_ids) == 6
    record_results(db, app, "x", found + extra, scan=_scan(db, app, "schedule"))
    assert db.query(Alert).filter_by(kind="new_medium").count() == 1  # nothing new: nothing said


def test_one_new_medium_issue_and_a_quiet_first_scan(db: Session) -> None:
    app = _plain_app(db)
    _switch_on(db, "new_medium")
    record_results(db, app, "x", [_f("a", Severity.medium)], scan=_scan(db, app, "first"))
    assert _kinds(db) == []
    record_results(
        db,
        app,
        "x",
        [_f("a", Severity.medium), _f("b", Severity.medium)],
        scan=_scan(db, app, "schedule"),
    )
    assert [a.title for a in db.query(Alert).all()] == ["shop: 1 new medium issue"]
