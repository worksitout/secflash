"""Tests for backup files made from Settings: admins only, the backup password write-only (stored
encrypted, in no answer and no log entry), no backup without it, the job on the queue (pg_dump
faked: its password in the environment, never its arguments), the file listed, downloaded,
opened and deleted, names that can't leave the folder, how many files are kept, the nightly
file once a night, and the Server page's backup watch counting it.

Uses: app.routes.backups, app.services.backups, worker.jobs.backup, worker.main,
worker.scheduling, tests.helpers.
Used by: pytest. Needs the test database.
"""

import io
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Event, Job, Setting
from app.services import backups
from core import backup_format
from core.config import get_settings
from tests.helpers import PASSWORD as LOGIN_PASSWORD
from tests.helpers import client, invite_user, setup_admin
from worker import light
from worker import main as worker_main
from worker import scheduling as worker_scheduling
from worker.jobs import backup as backup_job

URL = "/api/settings/backups"
BACKUP_PASSWORD = "nine tall ships at dawn"
FAKE_DUMP = b"PGDMP fake dump " + bytes(range(256)) * 20
NAME = "secflash-backup-2026-11-17-1430.sfbk"


def _admin() -> TestClient:
    c = client()
    setup_admin(c)
    return c


def _with_password(c: TestClient) -> None:
    r = c.put(f"{URL}/password", json={"password": BACKUP_PASSWORD})
    assert r.status_code == 200, r.text


@pytest.fixture
def fake_pg_dump(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """pg_dump replaced by a small program that writes FAKE_DUMP. Records how it was called."""
    seen: dict[str, Any] = {"code": 0}
    real = subprocess.Popen

    def popen(args: list[str], **kwargs: Any) -> Any:
        seen["args"] = list(args)
        seen["env"] = dict(kwargs["env"])
        script = (
            "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read()); "
            f"sys.stderr.write('pg_dump: error: no'); sys.exit({seen['code']})"
        )
        proc = real([sys.executable, "-c", script], stdin=subprocess.PIPE, **kwargs)
        assert proc.stdin is not None
        proc.stdin.write(FAKE_DUMP)
        proc.stdin.close()
        return proc

    monkeypatch.setattr(backup_job.shutil, "which", lambda _name: "/usr/bin/pg_dump")
    monkeypatch.setattr(backup_job.subprocess, "Popen", popen)
    return seen


def _file(kind: str, name: str, age_hours: float = 0, data: bytes = b"x") -> None:
    path = backups.folder(kind) / name
    path.write_bytes(data)
    when = (datetime.now(UTC) - timedelta(hours=age_hours)).timestamp()
    os.utime(path, (when, when))


def test_members_and_strangers_get_nothing(db: Session) -> None:
    admin = _admin()
    _with_password(admin)
    _file("manual", NAME)
    member, _ = invite_user(admin)
    calls = [
        ("get", URL, None),
        ("put", f"{URL}/password", {"password": "another long password"}),
        ("post", URL, None),
        ("get", f"{URL}/manual/{NAME}/file", None),
        ("delete", f"{URL}/manual/{NAME}", None),
    ]
    for method, url, body in calls:
        assert member.request(method, url, json=body).status_code == 403, url
        assert client().request(method, url, json=body).status_code == 401, url
    assert backups.path_of("manual", NAME) is not None
    assert db.scalar(select(Job).where(Job.kind == backups.KIND)) is None


def test_the_password_is_saved_encrypted_and_never_comes_back(db: Session) -> None:
    c = _admin()
    assert c.get(URL).json()["password_set"] is False
    r = c.put(f"{URL}/password", json={"password": BACKUP_PASSWORD})
    assert r.status_code == 200
    assert r.json()["password_set"] is True
    row = db.get(Setting, backups.PASSWORD_KEY)
    assert row is not None and row.is_secret
    assert BACKUP_PASSWORD not in row.value
    assert backups.password(db) == BACKUP_PASSWORD
    answers = [r.text, c.get(URL).text, c.get("/api/settings").text]
    assert all(BACKUP_PASSWORD not in text for text in answers)
    assert backups.PASSWORD_KEY not in c.get("/api/settings").text
    # Not one of the keys Integrations can show again.
    shown = c.post(f"/api/settings/secrets/{backups.PASSWORD_KEY}/reveal", json={"code": "000000"})
    assert shown.status_code == 404
    assert c.put("/api/settings", json={backups.PASSWORD_KEY: "x" * 20}).status_code == 400
    for event in db.scalars(select(Event)):
        assert BACKUP_PASSWORD not in event.message
        assert BACKUP_PASSWORD not in str(event.data)


def test_a_password_that_cant_be_used_is_refused_without_repeating_it(db: Session) -> None:
    c = _admin()
    short = c.put(f"{URL}/password", json={"password": "sevench"})
    assert short.status_code == 400
    assert "8 characters" in short.json()["detail"]
    assert "sevench" not in short.text
    login = c.put(f"{URL}/password", json={"password": LOGIN_PASSWORD})
    assert login.status_code == 400
    assert LOGIN_PASSWORD not in login.text
    assert c.put(f"{URL}/password", json={"password": "x" * 201}).status_code == 400
    assert c.get(URL).json()["password_set"] is False


def test_no_backup_until_a_password_is_set(db: Session) -> None:
    c = _admin()
    r = c.post(URL)
    assert r.status_code == 409
    assert db.scalar(select(Job).where(Job.kind == backups.KIND)) is None


def test_back_up_now_queues_one_job_and_answers_at_once(
    db: Session, fake_pg_dump: dict[str, Any]
) -> None:
    c = _admin()
    _with_password(c)
    r = c.post(URL)
    assert r.status_code == 202
    assert r.json()["running"] is True and r.json()["files"] == []
    assert "args" not in fake_pg_dump  # nothing ran in the request
    assert c.post(URL).status_code == 202
    jobs = list(db.scalars(select(Job).where(Job.kind == backups.KIND)))
    assert len(jobs) == 1 and jobs[0].status == "queued" and not jobs[0].heavy
    assert jobs[0].payload["kind"] == "manual"
    assert backups.KIND in light.LIGHT_KINDS


def test_the_job_makes_a_file_that_opens_with_the_password(
    db: Session, fake_pg_dump: dict[str, Any]
) -> None:
    c = _admin()
    _with_password(c)
    c.post(URL)
    assert worker_main.run_one(db, kinds={backups.KIND}) is True

    # The database password reached pg_dump in its environment, never on its command line.
    url = get_settings().database_url
    assert all("://" not in a and "PGPASSWORD" not in a for a in fake_pg_dump["args"])
    assert "--format=custom" in fake_pg_dump["args"]
    assert fake_pg_dump["env"]["PGDATABASE"] == url.rsplit("/", 1)[1]
    assert "PGPASSWORD" in fake_pg_dump["env"]
    assert "SECFLASH_SECRET_KEY" not in fake_pg_dump["env"]

    out = c.get(URL).json()
    assert out["running"] is False
    assert out["last_run"]["ok"] is True and out["last_run"]["error"] == ""
    (listed,) = out["files"]
    assert listed["kind"] == "manual"
    assert listed["name"].startswith("secflash-backup-") and listed["name"].endswith(".sfbk")
    assert listed["size"] > len(FAKE_DUMP)
    assert not list(backups.folder("manual").glob("*.part"))

    got = c.get(listed["file"])
    assert got.status_code == 200
    assert listed["name"] in got.headers["content-disposition"]
    assert got.headers["cache-control"] == "no-store"
    assert len(got.content) == listed["size"]
    assert b"PGDMP" not in got.content
    key = get_settings().secflash_secret_key
    assert key.encode() not in got.content
    meta, dump = backup_format.open_backup(io.BytesIO(got.content), BACKUP_PASSWORD)
    assert b"".join(dump) == FAKE_DUMP
    assert meta["env"] == {"SECFLASH_SECRET_KEY": key}
    with pytest.raises(backup_format.WrongPassword):
        backup_format.open_backup(io.BytesIO(got.content), "not the backup password")

    gone = c.delete(f"{URL}/manual/{listed['name']}")
    assert gone.status_code == 200 and gone.json()["files"] == []
    assert c.get(listed["file"]).status_code == 404
    assert c.delete(f"{URL}/manual/{listed['name']}").status_code == 404
    said = " ".join(e.message for e in db.scalars(select(Event)))
    assert "Backup made" in said and "Backup downloaded" in said and "Backup deleted" in said
    assert BACKUP_PASSWORD not in said and key not in said


def test_a_failed_dump_leaves_no_file_and_says_why(
    db: Session, fake_pg_dump: dict[str, Any]
) -> None:
    c = _admin()
    _with_password(c)
    fake_pg_dump["code"] = 1
    c.post(URL)
    assert worker_main.run_one(db, kinds={backups.KIND}) is True
    out = c.get(URL).json()
    assert out["files"] == [] and out["running"] is False
    assert out["last_run"]["ok"] is False
    assert "pg_dump: error: no" in out["last_run"]["error"]
    assert list(backups.folder("manual").iterdir()) == []


def test_a_missing_pg_dump_is_a_plain_failure(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    c = _admin()
    _with_password(c)
    monkeypatch.setattr(backup_job.shutil, "which", lambda _name: None)
    c.post(URL)
    assert worker_main.run_one(db, kinds={backups.KIND}) is True
    assert "pg_dump is not installed" in c.get(URL).json()["last_run"]["error"]


@pytest.mark.parametrize(
    "name",
    [
        "..%2F..%2Fetc%2Fpasswd",
        "secflash-backup-2026-11-17-1430.sfbk.part",
        "other.sfbk",
        "secflash-backup-2026-11-17-1430.sfbk%2F..%2F..%2Fx",
    ],
)
def test_only_backup_file_names_are_looked_up(db: Session, name: str) -> None:
    c = _admin()
    _file("manual", NAME)
    (backups.folder("manual") / (NAME + ".part")).write_bytes(b"half")
    assert c.get(f"{URL}/manual/{name}/file").status_code == 404
    assert c.delete(f"{URL}/manual/{name}").status_code == 404
    assert c.get(f"{URL}/weekly/{NAME}/file").status_code == 422
    assert backups.path_of("manual", NAME) is not None
    assert [f["name"] for f in c.get(URL).json()["files"]] == [NAME]  # no half-written file


def test_the_newest_files_are_kept(db: Session) -> None:
    for n in range(7):
        _file("manual", f"secflash-backup-2026-11-{10 + n:02d}-1200.sfbk", age_hours=100 - n)
    for n in range(9):
        _file("nightly", f"secflash-backup-2026-11-{10 + n:02d}-0200.sfbk", age_hours=100 - n)
    (backups.folder("nightly") / "secflash-backup-2026-11-01-0200.sfbk.part").write_bytes(b"half")
    assert len(backups.prune("manual")) == 2
    assert len(backups.prune("nightly")) == 2
    left = backups.list_files()
    assert sorted(f.name for f in left if f.kind == "manual") == [
        f"secflash-backup-2026-11-{d}-1200.sfbk" for d in range(12, 17)
    ]
    assert sorted(f.name for f in left if f.kind == "nightly") == [
        f"secflash-backup-2026-11-{d}-0200.sfbk" for d in range(12, 19)
    ]
    assert not list(backups.folder("nightly").glob("*.part"))


def test_two_backups_in_one_minute_get_two_names(db: Session) -> None:
    now = datetime(2026, 11, 17, 14, 30, tzinfo=UTC)
    assert backups.free_name("manual", now) == NAME
    _file("manual", NAME)
    assert backups.free_name("manual", now) == "secflash-backup-2026-11-17-1430-2.sfbk"
    assert backups.path_of("manual", "secflash-backup-2026-11-17-1430-2.sfbk") is None


def test_the_nightly_file_is_queued_once_a_night_with_a_password(
    db: Session, fake_pg_dump: dict[str, Any]
) -> None:
    night = datetime(2026, 11, 17, 2, 5, tzinfo=UTC)
    assert backups.queue_due_nightly(db, night) is False  # no password yet
    c = _admin()
    _with_password(c)
    assert backups.queue_due_nightly(db, night.replace(hour=1)) is False  # before the hour
    assert backups.queue_due_nightly(db, night) is True
    assert backups.queue_due_nightly(db, night + timedelta(hours=3)) is False
    (job,) = db.scalars(select(Job).where(Job.kind == backups.KIND))
    assert job.payload["kind"] == "nightly"
    assert worker_main.run_one(db, kinds={backups.KIND}) is True
    (made,) = backups.list_files()
    assert made.kind == "nightly"
    assert backups.queue_due_nightly(db, night + timedelta(days=1)) is True


def test_a_backup_being_made_puts_the_nightly_one_off_not_away(db: Session) -> None:
    c = _admin()
    _with_password(c)
    c.post(URL)
    night = datetime(2026, 11, 17, 2, 5, tzinfo=UTC)
    assert backups.queue_due_nightly(db, night) is False
    assert backups.nightly_due(db, night) == "2026-11-17"


def test_the_light_worker_queues_the_nightly_file(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = _admin()
    _with_password(c)
    monkeypatch.setattr(
        worker_scheduling, "utcnow", lambda: datetime(2026, 11, 17, 3, 0, tzinfo=UTC)
    )
    light.housekeeping(db)
    assert db.scalar(select(Job).where(Job.kind == backups.KIND)) is not None


def test_the_backup_watch_counts_a_good_nightly_file(db: Session) -> None:
    old = "2026-11-10T02:00:00+00:00"
    facts = {"backup": {"last_ok": old, "timer_enabled": True}, "unattended": {"x": 1}}
    assert backups.with_local(db, facts) == facts  # no nightly file yet
    at = "2026-11-17T02:00:09+00:00"
    backups.record_result(db, {"at": at, "kind": "manual", "ok": True, "name": NAME})
    assert backups.with_local(db, facts) == facts  # a manual file is not the nightly run
    backups.record_result(db, {"at": at, "kind": "nightly", "ok": False, "name": NAME})
    assert backups.with_local(db, facts) == facts  # nor is a failed one
    backups.record_result(db, {"at": at, "kind": "nightly", "ok": True, "name": NAME})
    seen = backups.with_local(db, facts)
    assert seen["backup"]["last_ok"] == at and seen["backup"]["timer_enabled"] is True
    assert seen["unattended"] == {"x": 1}
    assert backups.with_local(db, {"backup": {"last_ok": None}})["backup"]["last_ok"] == at
    newer = {"backup": {"last_ok": "2026-11-17T03:00:00+00:00"}}
    assert backups.with_local(db, newer) == newer  # backup.sh ran after it
    broken = {"backup": {"error": "unreadable"}}
    assert backups.with_local(db, broken) == broken
