"""Tests for the host watch job, reading a fake host root through the real host-audit runner: the
first look is a quiet baseline, a new SSH key makes one detection and one alert, a failed read
makes none, what's marked as expected stays quiet, alerts are grouped per rule per hour, a port
that comes back isn't new, and the job is queued on its timer, never in the hosted version.

Uses: worker.jobs.detect (alerts, compare, rules, run), worker.jobs.server.hostaudit, worker.light,
app.services (detections, schedules), tests.host_watch_helpers. Used by: pytest.
"""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, Detection, HostWatch, Job, Server
from app.services import detections, schedules
from app.services.alerts import ALL_KINDS, save_enabled_kinds
from core import cloud_mode
from core.codes import resolve
from tests.host_watch_helpers import authorized, fake_box, key, listen, load_watch, write
from worker import light
from worker.jobs.detect.alerts import ALERT_KIND
from worker.jobs.detect.compare import Seen, compare
from worker.jobs.detect.rules import describe
from worker.jobs.detect.run import KIND, queue_due_host_watch, run_host_watch
from worker.jobs.server import hostaudit
from worker.main import run_one
from worker.queue import enqueue

T0 = datetime(2026, 11, 10, 12, tzinfo=UTC)
MINUTES = timedelta(minutes=5)
KEYS = "home/alice/.ssh/authorized_keys"
Look = Callable[[int], list[Detection]]


@pytest.fixture
def box(db: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    """A local server whose host watch reads a fake host root through the real runner."""
    host, proc = fake_box(tmp_path)
    watch = load_watch()
    monkeypatch.setattr(hostaudit, "configured", lambda: True)
    monkeypatch.setattr(hostaudit, "run_watch", lambda: watch.collect(host, proc))
    # The events look (logins, load, traffic) has its own tests: tests/test_event_watch.py.
    monkeypatch.setattr(hostaudit, "run_events", lambda memory: {"version": 0, "parts": {}})
    db.add(Server(name="box", host="box.example", is_local=True))
    db.commit()
    return host, proc


@pytest.fixture
def look(db: Session) -> Look:
    """Run the job as if it were look number n (five minutes apart); returns every detection."""

    def run(n: int) -> list[Detection]:
        server = db.scalars(select(Server)).one()
        job = Job(kind=KIND, payload={"server_id": server.id})
        run_host_watch(db, job, now=T0 + n * MINUTES)
        return list(db.scalars(select(Detection).order_by(Detection.id)))

    return run


def _alerts(db: Session) -> list[Alert]:
    return list(db.scalars(select(Alert).where(Alert.kind == ALERT_KIND).order_by(Alert.id)))


def test_the_first_look_is_the_baseline_and_stays_quiet(
    db: Session, box: tuple[Path, Path], look: Look
) -> None:
    assert look(0) == [] and _alerts(db) == []
    row = db.scalars(select(HostWatch)).one()
    assert row.baseline_at == T0 and row.checked_at == T0 and row.error == "" and row.unread == []
    assert set(row.state["parts"]) == {
        "accounts",
        "admin_groups",
        "ssh_keys",
        "sudoers",
        "pam",
        "cron",
        "systemd",
        "preload",
        "ports",
    }
    assert look(1) == [] and _alerts(db) == []  # nothing moved


def test_a_new_ssh_key_makes_one_detection_and_one_urgent_alert(
    db: Session, box: tuple[Path, Path], look: Look
) -> None:
    host, _ = box
    look(0)
    write(host, KEYS, authorized(b"first-key", b"second-key"))
    (found,) = look(1)
    fingerprint = key(b"second-key")[1]
    assert found.check_id == "detect.ssh_key" and found.severity == "critical"
    assert found.title == "New SSH key for alice" and fingerprint in found.detail
    assert found.item == f"alice {fingerprint}" and found.status == "new"
    assert resolve(found.check_id).code == "SF-DET-101"
    (alert,) = _alerts(db)
    assert alert.title == "box: New SSH key for alice" and alert.severity == "critical"
    assert "private.example" not in found.detail + alert.message  # the key's comment
    # The message links to the Detections page instead of naming it.
    assert alert.link == "/monitoring/detections" and "Monitoring" not in alert.message
    assert len(look(2)) == 1 and len(_alerts(db)) == 1  # seen once, said once


def test_a_failed_read_is_never_a_change(db: Session, box: tuple[Path, Path], look: Look) -> None:
    host, _ = box
    look(0)
    keys = host / KEYS
    keys.unlink()
    keys.mkdir()  # the file is there but can't be opened
    assert look(1) == []
    row = db.scalars(select(HostWatch)).one()
    assert [u["part"] for u in row.unread] == ["ssh_keys"]
    keys.rmdir()
    write(host, KEYS, authorized(b"first-key"))
    assert look(2) == []  # readable again with the same key: still nothing
    assert db.scalars(select(HostWatch)).one().unread == []


def test_a_look_that_gets_nothing_keeps_the_baseline(
    db: Session, box: tuple[Path, Path], look: Look, monkeypatch: pytest.MonkeyPatch
) -> None:
    look(0)
    before = dict(db.scalars(select(HostWatch)).one().state)

    def down() -> dict[str, Any]:
        raise hostaudit.HostAuditError("could not reach host-audit: ConnectError")

    monkeypatch.setattr(hostaudit, "run_watch", down)
    assert look(1) == []
    row = db.scalars(select(HostWatch)).one()
    assert row.error.startswith("could not reach") and row.state == before
    assert detections.state(db)["reason"] == detections.FAILED


def test_marking_as_expected_keeps_the_same_thing_quiet(
    db: Session, box: tuple[Path, Path], look: Look
) -> None:
    _, proc = box
    look(0)
    tcp = (proc / "1/net/tcp").read_text(encoding="utf-8")
    write(proc, "1/net/tcp", tcp + listen(8080))
    (first,) = look(1)
    assert first.title == "New listening port 8080 on 0.0.0.0" and len(_alerts(db)) == 1  # noqa: S104
    detections.set_expected(db, first, True)
    db.commit()
    write(proc, "1/net/tcp", tcp)
    look(2)
    row = db.scalars(select(HostWatch)).one()
    row.state = {**row.state, "parts": {**row.state["parts"], "ports": {"items": {}, "gone": {}}}}
    db.commit()  # as if the port had been gone for longer than it is remembered
    write(proc, "1/net/tcp", tcp + listen(8080) + listen(9090))
    found = look(3)
    by_item = {d.item: d.status for d in found[1:]}
    assert by_item["0.0.0.0:8080"] == "expected" and by_item["0.0.0.0:9090"] == "new"  # noqa: S104
    assert first.status == "expected"
    assert all("8080" not in a.message for a in _alerts(db)[1:])


def test_a_port_that_comes_back_is_not_new(db: Session, box: tuple[Path, Path], look: Look) -> None:
    _, proc = box
    look(0)
    tcp = (proc / "1/net/tcp").read_text(encoding="utf-8")
    write(proc, "1/net/tcp", tcp.replace(listen(443), ""))  # a restart during the look
    assert look(1) == []
    write(proc, "1/net/tcp", tcp)
    assert look(2) == []


def test_alerts_are_grouped_per_rule_per_hour(
    db: Session, box: tuple[Path, Path], look: Look
) -> None:
    host, _ = box
    look(0)
    write(host, "etc/cron.d/one", "* * * * * root /tmp/one\n")
    assert len(look(1)) == 1 and len(_alerts(db)) == 1
    write(host, "etc/cron.d/two", "* * * * * root /tmp/two\n")
    write(host, "etc/cron.d/three", "* * * * * root /tmp/three\n")
    assert len(look(2)) == 3 and len(_alerts(db)) == 1  # the same rule waits for its hour
    write(host, KEYS, authorized(b"first-key", b"other"))
    assert len(look(3)) == 4 and len(_alerts(db)) == 2  # another rule goes out at once
    look(13)  # 65 minutes after the first alert
    held = _alerts(db)[-1]
    assert len(_alerts(db)) == 3
    assert (
        held.title == "box: 2 detections, Cron job added or changed" and held.severity == "medium"
    )
    assert "/etc/cron.d/two" in held.message and "/etc/cron.d/three" in held.message
    assert all(d.alerted_at is not None for d in db.scalars(select(Detection)))


def test_no_alert_when_the_kind_is_off_but_the_row_is_kept(
    db: Session, box: tuple[Path, Path], look: Look
) -> None:
    host, _ = box
    save_enabled_kinds(db, set(ALL_KINDS) - {ALERT_KIND})
    look(0)
    write(host, "etc/sudoers.d/extra", "evil ALL=(ALL) NOPASSWD:ALL\n")
    (found,) = look(1)
    assert found.check_id == "detect.sudoers" and found.severity == "critical"
    assert _alerts(db) == []


def test_a_new_shape_of_reading_starts_a_new_baseline(
    db: Session, box: tuple[Path, Path], look: Look, monkeypatch: pytest.MonkeyPatch
) -> None:
    host, _ = box
    look(0)
    monkeypatch.setattr(load_watch(), "VERSION", 2)
    monkeypatch.setattr(
        hostaudit, "run_watch", lambda: {**load_watch().collect(*box), "version": 2}
    )
    write(host, KEYS, authorized(b"first-key", b"second-key"))
    assert look(1) == []
    assert db.scalars(select(HostWatch)).one().state["version"] == 2


@pytest.mark.parametrize(
    ("seen", "check_id", "severity", "title"),
    [
        (
            Seen("accounts", "toor", None, {"uid": "0", "shell": "/bin/sh", "password": "set"}),
            "detect.account.uid0",
            "critical",
            "New account toor has root's user ID",
        ),
        (
            Seen(
                "accounts",
                "www-data",
                {"uid": "33", "shell": "/usr/sbin/nologin", "password": "locked"},
                {"uid": "0", "shell": "/bin/bash", "password": "locked"},
            ),
            "detect.account.uid0",
            "critical",
            "Account www-data now has root's user ID",
        ),
        (
            Seen("accounts", "dev", None, {"uid": "1001", "shell": "/bin/bash", "password": "set"}),
            "detect.account.new",
            "medium",
            "New account dev",
        ),
        (
            Seen(
                "accounts",
                "svc",
                None,
                {"uid": "998", "shell": "/usr/sbin/nologin", "password": "locked"},
            ),
            "detect.account.new",
            "info",
            "New account svc",
        ),
        (
            Seen(
                "accounts",
                "www-data",
                {"uid": "33", "shell": "/usr/sbin/nologin", "password": "locked"},
                {"uid": "33", "shell": "/bin/bash", "password": "set"},
            ),
            "detect.account.changed",
            "medium",
            "Account www-data changed",
        ),
        (
            Seen("admin_groups", "docker:dev", None, ""),
            "detect.account.admin_group",
            "medium",
            "dev joined the docker group",
        ),
        (
            Seen("sudoers", "/etc/sudoers", "aaaa", "bbbb"),
            "detect.sudoers",
            "critical",
            "Sudo rules file changed: /etc/sudoers",
        ),
        (
            Seen("pam", "/etc/pam.d/sshd", "aaaa", "bbbb"),
            "detect.pam",
            "medium",
            "PAM file changed: /etc/pam.d/sshd",
        ),
        (
            Seen("systemd", "/etc/systemd/system/x.service", None, "aaaa"),
            "detect.systemd.service",
            "medium",
            "New systemd unit: /etc/systemd/system/x.service",
        ),
        (
            Seen(
                "systemd",
                "/etc/systemd/system/timers.target.wants/x.timer",
                None,
                "-> /etc/systemd/system/x.timer",
            ),
            "detect.systemd.timer",
            "medium",
            "Systemd timer linked: /etc/systemd/system/timers.target.wants/x.timer",
        ),
        (
            Seen("preload", "/usr/lib/libhide.so", None, ""),
            "detect.preload",
            "critical",
            "Library preloaded into every program: /usr/lib/libhide.so",
        ),
        (
            Seen("ports", "10.0.0.5:6379", None, "private"),
            "detect.port",
            "info",
            "New listening port 6379 on 10.0.0.5",
        ),
        (
            Seen("ports", ":::8443", None, "public"),
            "detect.port",
            "medium",
            "New listening port 8443 on ::",
        ),
    ],
)
def test_each_change_gets_its_rule(seen: Seen, check_id: str, severity: str, title: str) -> None:
    found = describe(seen)
    assert found is not None
    assert (found.check_id, found.severity, found.title) == (check_id, severity, title)
    code = resolve(check_id)
    assert code.code.startswith("SF-DET-") and code.code != "SF-DET-099" and code.attack


def test_an_account_change_says_what_moved_and_marks_cover_that_state() -> None:
    was = {"uid": "33", "shell": "/usr/sbin/nologin", "password": "locked"}
    found = describe(Seen("accounts", "www-data", was, {**was, "shell": "/bin/bash"}))
    assert found is not None
    assert found.detail == "Shell was /usr/sbin/nologin, now /bin/bash."
    other = describe(Seen("accounts", "www-data", was, {**was, "password": "set"}))
    assert other is not None and other.location != found.location


def test_what_went_away_or_an_unknown_part_makes_nothing() -> None:
    state = {"version": 1, "parts": {"cron": {"items": {"/etc/crontab": "aaaa"}, "gone": {}}}}
    reading = {"version": 1, "parts": {"cron": {"ok": True, "items": {}}}}
    seen, new_state, unread = compare(state, reading, T0)
    assert seen == [] and unread == [] and new_state["parts"]["cron"]["items"] == {}
    assert describe(Seen("something_new", "x", None, "")) is None
    assert describe(Seen("ssh_keys", "root SHA256:x", "ssh-rsa", "ssh-ed25519")) is None


def _waiting(db: Session) -> list[Job]:
    return list(db.scalars(select(Job).where(Job.kind == KIND)))


def test_it_is_queued_on_its_timer_and_runs_on_the_light_worker(
    db: Session, box: tuple[Path, Path]
) -> None:
    assert KIND in light.LIGHT_KINDS
    assert schedules.TIMERS[schedules.HOST_WATCH].default == 5
    queue_due_host_watch(db, now=T0)
    queue_due_host_watch(db, now=T0)  # one waiting is enough
    assert len(_waiting(db)) == 1
    assert run_one(db, kinds=light.LIGHT_KINDS) is True
    row = db.scalars(select(HostWatch)).one()
    assert row.baseline_at is not None and row.checked_at is not None
    queue_due_host_watch(db, now=row.checked_at + timedelta(minutes=4))
    assert len(_waiting(db)) == 1  # not due yet
    queue_due_host_watch(db, now=row.checked_at + timedelta(minutes=6))
    assert len(_waiting(db)) == 2


def test_a_look_that_breaks_waits_for_its_next_turn(
    db: Session, box: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """An answer nobody expected fails the job, but the look counts as tried: it isn't queued
    again on every pass of the worker."""

    def not_json() -> dict[str, Any]:
        raise ValueError("Expecting value: line 1 column 1 (char 0)")

    monkeypatch.setattr(hostaudit, "run_watch", not_json)
    queue_due_host_watch(db)
    assert run_one(db, kinds=light.LIGHT_KINDS) is True
    db.expire_all()
    assert [job.status for job in _waiting(db)] == ["failed"]
    queue_due_host_watch(db)
    assert len(_waiting(db)) == 1


def test_off_on_the_schedules_page_queues_nothing(db: Session, box: tuple[Path, Path]) -> None:
    schedules.save(db, schedules.HOST_WATCH, 0)
    db.commit()
    queue_due_host_watch(db, now=T0)
    assert _waiting(db) == []
    assert detections.state(db)["reason"] == detections.OFF


def test_it_never_runs_in_the_hosted_version(
    db: Session, box: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.undo()  # the real hostaudit.configured() and run_watch()
    monkeypatch.setattr(cloud_mode, "enabled", lambda: True)
    queue_due_host_watch(db, now=T0)
    assert _waiting(db) == []
    server = db.scalars(select(Server)).one()
    enqueue(db, KIND, {"server_id": server.id}, max_attempts=1)
    db.commit()
    assert run_one(db, kinds=light.LIGHT_KINDS) is True  # a job left in the queue reads nothing
    row = db.scalars(select(HostWatch)).one()
    assert row.error == cloud_mode.HOST_CHECKS_OFF and row.state == {} and row.baseline_at is None
    assert detections.state(db)["reason"] == detections.HOSTED


def test_a_local_server_is_needed(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hostaudit, "configured", lambda: True)
    queue_due_host_watch(db, now=T0)
    assert _waiting(db) == []
    assert detections.state(db)["reason"] == detections.NOT_SET_UP
