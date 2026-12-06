"""Tests for the events look of the host watch job, reading fake log files and a fake /proc through
the real host-audit runner: the first look is a quiet baseline, a burst of failed logins makes one
detection and one alert, a rotated file isn't replayed, an unreadable one makes nothing, nothing
stored holds a log line or a user name, a mark keeps the same thing quiet, a normal busy day stays
quiet, and a process pinning the CPU is named with its container once the first day is over.

Uses: worker.jobs.detect (rules, run, signals), worker.jobs.server.hostaudit, app.services
(channel_rules, detections), tests.event_watch_helpers, tests.host_watch_helpers. Used by: pytest.
"""

import json
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, Detection, HostWatch, Job, Server
from app.services import channel_rules, detections
from app.services.alerts import urgent as goes_out_at_once
from core import cloud_mode
from core.codes import resolve
from tests.event_watch_helpers import (
    APP_ID,
    ATTACKER,
    AUTH,
    HOME,
    OFFICE,
    T0,
    TYPED,
    accepted,
    add,
    burst,
    container,
    failed,
    load,
    net_dev,
    process,
    put,
)
from tests.host_watch_helpers import authorized, fake_box, load_watch, write
from worker.jobs.detect.alerts import ALERT_KIND
from worker.jobs.detect.compare import REMEMBER, Seen
from worker.jobs.detect.rules import describe
from worker.jobs.detect.run import EVENTS, KIND, run_host_watch
from worker.jobs.detect.signals import SIGNALS
from worker.jobs.server import hostaudit

LOOK = timedelta(minutes=5)
RUN_EVENTS = hostaudit.run_events  # the real one: the `look` fixture puts the runner in its place
Look = Callable[[int], list[Detection]]
Box = tuple[Path, Path]


def _at(n: int) -> datetime:
    """A moment inside look n's five minutes, for a log line."""
    return T0 + (n - 1) * LOOK + timedelta(minutes=1)


@pytest.fixture
def box(db: Session, tmp_path: Path) -> Box:
    """A local server with logs and a /proc; root and alice have logged in from HOME before."""
    host, proc = fake_box(tmp_path)
    put(host, AUTH, accepted(T0 - LOOK, HOME, "root") + accepted(T0 - LOOK, HOME, "alice"))
    container(host, APP_ID, "app")
    process(proc, 1, "systemd", 5.0, started=0.0)
    net_dev(proc, eth0=1000)
    db.add(Server(name="box", host="box.example", is_local=True))
    db.commit()
    return host, proc


@pytest.fixture
def look(db: Session, box: Box, monkeypatch: pytest.MonkeyPatch) -> Look:
    """Run the job as look number n (five minutes apart), the way the worker gets its answers:
    as JSON. Returns every detection so far."""
    host, proc = box
    watch, events = load_watch(), load("events")
    monkeypatch.setattr(hostaudit, "configured", lambda: True)
    monkeypatch.setattr(hostaudit, "run_watch", lambda: watch.collect(host, proc))

    def run(n: int) -> list[Detection]:
        now = T0 + n * LOOK
        write(proc, "uptime", f"{1000 + n * 300}.00 0.00\n")

        def run_events(memory: dict[str, Any]) -> dict[str, Any]:
            out = events.collect(host, proc, memory, now=now.timestamp())
            return dict(json.loads(json.dumps(out)))

        monkeypatch.setattr(hostaudit, "run_events", run_events)
        server = db.scalars(select(Server)).one()
        run_host_watch(db, Job(kind=KIND, payload={"server_id": server.id}), now=now)
        return list(db.scalars(select(Detection).order_by(Detection.id)))

    return run


def _alerts(db: Session) -> list[Alert]:
    return list(db.scalars(select(Alert).where(Alert.kind == ALERT_KIND).order_by(Alert.id)))


def _state(db: Session) -> dict[str, Any]:
    return dict(db.scalars(select(HostWatch)).one().state[EVENTS])


def _forget(db: Session, part: str | None = None) -> None:
    """As if the first day were over, or as if `part` had forgotten what went away."""
    row = db.scalars(select(HostWatch)).one()
    events = dict(row.state[EVENTS])
    if part is None:
        events["memory"] = {**events["memory"], "since": events["memory"]["since"] - 2 * 86_400}
    else:
        events["parts"] = {**events["parts"], part: {"items": {}, "gone": {}}}
    row.state = {**row.state, EVENTS: events}
    db.commit()


def test_the_first_look_is_the_baseline_and_stays_quiet(db: Session, box: Box, look: Look) -> None:
    host, _ = box
    add(host, AUTH, burst(T0 - LOOK, ATTACKER, 40) + accepted(T0 - LOOK, ATTACKER, "root"))
    assert look(0) == [] and _alerts(db) == []
    row = db.scalars(select(HostWatch)).one()
    assert row.unread == [] and row.baseline_at == T0
    assert set(_state(db)["parts"]) == set(SIGNALS)
    assert look(1) == [] and _alerts(db) == []  # nothing new was written


def test_a_burst_of_failed_logins_makes_one_detection_and_one_alert(
    db: Session, box: Box, look: Look
) -> None:
    host, _ = box
    look(0)
    add(host, AUTH, burst(_at(1), ATTACKER, 30))
    (found,) = look(1)
    assert (found.check_id, found.watch, found.severity) == ("detect.login.burst", "log", "info")
    assert found.title == f"Many failed SSH logins from {ATTACKER}" and found.item == ATTACKER
    assert found.detail.startswith("30 failed logins in 10 minutes.")
    assert resolve(found.check_id).code == "SF-DET-401"
    (alert,) = _alerts(db)
    assert alert.title == f"box: Many failed SSH logins from {ATTACKER}"
    add(host, AUTH, burst(_at(2), OFFICE, 50))  # guessing goes on, from somewhere else
    assert len(look(2)) == 1 and len(look(3)) == 1 and len(_alerts(db)) == 1


def test_a_rotated_log_is_not_replayed(db: Session, box: Box, look: Look) -> None:
    host, _ = box
    look(0)
    add(host, AUTH, burst(_at(1), ATTACKER, 30))
    assert len(look(1)) == 1
    _forget(db, "login_burst")  # even with the first burst forgotten
    (host / AUTH).rename(host / "var/log/auth.log.1")
    put(host, AUTH, b"")
    assert len(look(2)) == 1 and len(look(3)) == 1


def test_an_unreadable_log_makes_nothing_and_is_said(db: Session, box: Box, look: Look) -> None:
    host, _ = box
    look(0)
    before = _state(db)
    (host / AUTH).rename(host / "var/log/kept")
    (host / AUTH).mkdir()  # the file is there but can't be opened
    assert look(1) == []
    row = db.scalars(select(HostWatch)).one()
    assert [u["part"] for u in row.unread] == ["logins"] and row.error == ""
    assert _state(db)["memory"]["logins"] == before["memory"]["logins"]
    assert detections.state(db)["unread"][0]["part"] == "logins"
    (host / AUTH).rmdir()
    (host / "var/log/kept").rename(host / AUTH)
    assert look(2) == [] and db.scalars(select(HostWatch)).one().unread == []


def test_nothing_stored_holds_a_log_line_or_a_user_name(db: Session, box: Box, look: Look) -> None:
    host, _ = box
    look(0)
    names = [TYPED, *(f"{TYPED}{i}" for i in range(15))]
    lines = b"".join(failed(_at(1), ATTACKER, name, 2000 + i) for i, name in enumerate(names))
    add(host, AUTH, lines + accepted(_at(1) + timedelta(seconds=30), ATTACKER, "alice"))
    found = look(1)
    assert {d.check_id for d in found} == {
        "detect.login.spray",
        "detect.login.after_burst",
        "detect.login.new_address",
    }
    stored = json.dumps(_state(db))
    stored += "".join(d.title + d.detail + d.item + d.location for d in found)
    stored += "".join(a.title + a.message for a in _alerts(db))
    for secret in (TYPED, "alice", "Failed password", "sshd"):
        assert secret not in stored, secret
    assert ATTACKER in stored and "16 failed logins for 16 different user names" in stored


def test_a_login_after_failed_tries_and_a_new_root_login_are_urgent(
    db: Session, box: Box, look: Look
) -> None:
    host, _ = box
    look(0)
    add(
        host,
        AUTH,
        burst(_at(1), ATTACKER, 12) + accepted(_at(1).replace(second=40), ATTACKER, "root"),
    )
    add(host, AUTH, accepted(_at(1), HOME, "root") + accepted(_at(1), HOME, "alice"))  # as always
    by_rule = {d.check_id: d for d in look(1)}
    assert set(by_rule) == {"detect.login.after_burst", "detect.login.root"}
    after, root = by_rule["detect.login.after_burst"], by_rule["detect.login.root"]
    assert after.title == f"SSH login from {ATTACKER} after 12 failed tries"
    assert after.detail == (
        "Someone logged in with a key at 2026-11-10 12:01 UTC, after 12 failed logins from the "
        "same address."
    )
    assert root.title == f"Root logged in over SSH from {ATTACKER}"
    alerts = _alerts(db)
    assert len(alerts) == 2 and {a.severity for a in alerts} == {"critical"}
    assert all(goes_out_at_once(a.kind, a.severity) for a in alerts)
    urgent = {s.check_id for s in SIGNALS.values() if s.severity == "critical"}
    assert urgent == {"detect.login.after_burst", "detect.login.root"}
    assert "root login" in channel_rules.ALWAYS_NOW_TEXT


def test_a_login_from_a_new_address_is_one_detection_then_known(
    db: Session, box: Box, look: Look
) -> None:
    host, _ = box
    look(0)
    add(host, AUTH, accepted(_at(1), OFFICE, "alice", "password"))
    (found,) = look(1)
    assert (found.check_id, found.severity) == ("detect.login.new_address", "medium")
    assert found.title == f"SSH login from a new address: {OFFICE}"
    assert "with a password" in found.detail and found.location == OFFICE
    add(host, AUTH, accepted(_at(3), OFFICE, "alice") + accepted(_at(3), HOME, "alice"))
    assert len(look(2)) == 1 and len(look(3)) == 1 and len(_alerts(db)) == 1


def test_marking_as_expected_keeps_the_same_address_quiet(
    db: Session, box: Box, look: Look
) -> None:
    host, _ = box
    look(0)
    add(host, AUTH, accepted(_at(1), OFFICE, "root"))
    (first,) = look(1)
    assert first.check_id == "detect.login.root" and len(_alerts(db)) == 1
    detections.set_expected(db, first, True)
    db.commit()
    look(2)
    _forget(db, "root_logins")  # long after: the address is no longer remembered
    add(host, AUTH, accepted(_at(3), OFFICE, "root") + accepted(_at(3), ATTACKER, "root"))
    found = look(3)
    assert {d.item: d.status for d in found[1:]} == {OFFICE: "expected", ATTACKER: "new"}
    alerts = _alerts(db)
    assert len(alerts) == 1  # the same rule waits for its hour, and the marked one never goes
    look(14)
    assert OFFICE not in _alerts(db)[-1].title + _alerts(db)[-1].message


def test_a_normal_busy_day_stays_quiet(db: Session, box: Box, look: Look) -> None:
    host, proc = box
    look(0)
    _forget(db)
    process(proc, 80, "restic", 2.0)
    process(proc, 81, "node", 2.0, container=APP_ID)
    sent = 1000
    for n in range(1, 7):
        bots = b"".join(
            failed(_at(n), f"203.0.113.{i}", f"name{i}", 3000 + i) for i in range(1, 80)
        )
        mistyped = burst(_at(n), HOME, 4, "alice") + accepted(_at(n).replace(second=50), HOME)
        add(host, AUTH, bots + mistyped)
        process(proc, 80, "restic", 2.0 + min(n, 2) * 295)  # a backup: flat out for ten minutes
        process(proc, 81, "node", 2.0 + n * 240, container=APP_ID)  # an app in a busy hour
        sent += 900 * 1024**2 if n == 2 else 20 * 1024**2  # the backup's upload, on day one
        net_dev(proc, eth0=sent)
        assert look(n) == [], n
    assert _alerts(db) == [] and db.scalars(select(HostWatch)).one().unread == []


def test_a_log_that_got_shorter_is_a_detection(db: Session, box: Box, look: Look) -> None:
    host, _ = box
    look(0)
    (host / AUTH).write_bytes(b"")
    (found,) = look(1)
    assert (found.check_id, found.severity) == ("detect.log.shrunk", "medium")
    assert found.title == "Log file got shorter: /var/log/auth.log"
    assert resolve(found.check_id).attack == ("T1070",)
    assert len(look(2)) == 1


def test_a_process_pinning_the_cpu_is_named_with_its_container(
    db: Session, box: Box, look: Look
) -> None:
    _, proc = box
    look(0)
    _forget(db)  # the first day is over
    for n in range(1, 5):
        process(proc, 70, "xmrig", 2.0 + n * 295, container=APP_ID)
        found = look(n)
        assert len(found) == (1 if n >= 3 else 0), n
    (miner,) = found
    assert (miner.check_id, miner.watch, miner.severity) == ("detect.cpu.pinned", "host", "medium")
    assert miner.title == "xmrig is pinning the CPU in the container app"
    assert miner.detail.startswith("It has used 98% of one core or more for 15 minutes")
    assert miner.location == "xmrig in the container app"
    assert resolve(miner.check_id).code == "SF-DET-501"
    assert TYPED not in json.dumps(_state(db))  # its command line


def test_what_is_busy_on_the_first_day_becomes_the_baseline(
    db: Session, box: Box, look: Look
) -> None:
    _, proc = box
    look(0)
    for n in range(1, 5):
        process(proc, 70, "postgres", 2.0 + n * 295, container=APP_ID)
        assert look(n) == []
    _forget(db)
    process(proc, 70, "postgres", 2.0 + 5 * 295, container=APP_ID)
    assert look(5) == []  # it was seen doing that before


def test_an_older_host_audit_keeps_the_host_watch_working(
    db: Session, box: Box, look: Look, monkeypatch: pytest.MonkeyPatch
) -> None:
    host, _ = box
    look(0)
    before = _state(db)

    # An image built before the events look answers without it.
    monkeypatch.setattr(hostaudit, "run_host_audit", lambda *_, **__: {})
    monkeypatch.setattr(hostaudit, "run_events", RUN_EVENTS)
    write(host, "home/alice/.ssh/authorized_keys", authorized(b"first-key", b"second-key"))
    server = db.scalars(select(Server)).one()
    run_host_watch(db, Job(kind=KIND, payload={"server_id": server.id}), now=T0 + LOOK)
    (found,) = db.scalars(select(Detection))
    assert found.check_id == "detect.ssh_key"
    row = db.scalars(select(HostWatch)).one()
    assert [u["part"] for u in row.unread] == [EVENTS] and "update.sh" in row.unread[0]["why"]
    assert _state(db) == before


def test_the_events_look_never_runs_in_the_hosted_version(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cloud_mode, "enabled", lambda: True)
    with pytest.raises(hostaudit.HostAuditError, match=cloud_mode.HOST_CHECKS_OFF):
        hostaudit.run_events({"since": 1})


def test_the_memory_goes_back_to_host_audit(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: dict[str, Any] = {}

    def answer(tools: tuple[str, ...], timeout: float, memory: Any) -> dict[str, Any]:
        asked.update(tools=tools, memory=memory)
        return {"events": {"version": 1, "parts": {}, "memory": {"since": 2}}}

    monkeypatch.setattr(hostaudit, "run_host_audit", answer)
    assert hostaudit.run_events({"since": 1})["memory"] == {"since": 2}
    assert asked == {"tools": ("events",), "memory": {"since": 1}}


@pytest.mark.parametrize("part", sorted(SIGNALS))
def test_every_rule_has_a_code_a_technique_and_says_how_sure_it_is(part: str) -> None:
    found = describe(Seen(part, "item", None, {"address": HOME, "count": 3}))
    assert found is not None and found.location == "item" and "{" not in found.title + found.detail
    code = resolve(found.check_id)
    assert code.code.startswith(("SF-DET-4", "SF-DET-5")) and code.attack
    level, note = code.confidence
    assert level in ("high", "medium", "low") and note.endswith(".")
    assert describe(Seen(part, "item", {"count": 3}, {"count": 4})) is None  # still there
    assert (part in REMEMBER) == (SIGNALS[part].remember is not None)


def test_the_api_says_which_watch_and_how_sure(db: Session, box: Box, look: Look) -> None:
    host, _ = box
    look(0)
    add(host, AUTH, accepted(_at(1), OFFICE, "alice"))
    write(host, "etc/cron.d/new", "* * * * * root /tmp/x\n")
    look(1)
    by_code = {item["code"]: item for item in detections.listing(db, now=T0 + LOOK)}
    login, cron = by_code["SF-DET-403"], by_code["SF-DET-201"]
    assert (login["watch"], login["confidence"]) == ("log", "medium")
    assert login["confidence_note"] == "Your own login from a new network looks the same."
    assert (cron["watch"], cron["confidence"], cron["confidence_note"]) == ("host", "high", "")
