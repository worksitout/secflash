"""Tests for the DMARC reports jobs against a fake IMAP server over TLS: a read stores each new
report once (rows with addresses, counts and results; never an email address), remembers where it
stopped and never marks, moves or deletes a mail unless "move read reports" is on, turns the rows
into issues (alerting about unknown senders only when the app asks for it), says in plain words
when the mailbox fails, and starts over when the folder is made anew. Test the connection reports
what it saw; queue_due_dmarc picks a due mailbox of an open app.

Uses: tests (fake_imap, threat_fakes), app.services.dmarc, worker.jobs.dmarc. Used by: pytest.
"""

import gzip
import io
import ssl
import zipfile
from datetime import UTC, datetime
from email.message import EmailMessage
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from app.models import Alert, App, DmarcMailbox, DmarcRecord, DmarcReport, Finding, Job
from app.services import dmarc
from tests.fake_imap import FakeImap
from tests.threat_fakes import add_app
from worker.jobs.dmarc import findings as say
from worker.jobs.dmarc.imap import connect
from worker.jobs.dmarc.names import Namer
from worker.jobs.dmarc.run import queue_due_dmarc, run_dmarc_read, run_dmarc_test

GOOGLE = (Path(__file__).parent / "fixtures" / "dmarc" / "google.xml").read_bytes()
NOW = datetime(2026, 11, 21, 9, 0, tzinfo=UTC)
NAMES = {
    ("41.220.85.209.in-addr.arpa.", "PTR"): ["mail-ed1-f41.google.com"],
    ("mail-ed1-f41.google.com", "A"): ["209.85.220.41"],
    # A reverse name that doesn't point back: the address stays unnamed.
    ("43.101.220.185.in-addr.arpa.", "PTR"): ["mail.google.com"],
}


def _mail(attachment: bytes, name: str, ctype: str = "application/zip") -> bytes:
    msg = EmailMessage()
    msg["From"] = "noreply-dmarc-support@google.com"
    msg["To"] = "dmarc@harborgoods.example"
    msg["Subject"] = "Report domain: harborgoods.example"
    msg.set_content("Aggregate report attached.")
    main, sub = ctype.split("/")
    msg.add_attachment(attachment, maintype=main, subtype=sub, filename=name)
    return msg.as_bytes()


def _zipped(xml: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("google.com!harborgoods.example!1795132800!1795219199.xml", xml)
    return buf.getvalue()


def _other_domain() -> bytes:
    return GOOGLE.replace(b"harborgoods.example", b"elsewhere.example").replace(
        b"17000000000000000001", b"17000000000000000099"
    )


def _folders() -> dict[str, dict[int, bytes]]:
    plain = EmailMessage()
    plain["Subject"] = "Not a report"
    plain.set_content("hello")
    return {
        "DMARC": {
            11: _mail(_zipped(GOOGLE), "report.zip"),
            12: plain.as_bytes(),
            13: _mail(gzip.compress(GOOGLE), "again.xml.gz", "application/gzip"),  # the same one
            14: _mail(_other_domain(), "other.xml", "text/xml"),  # another domain's report
            15: _mail(b"<feedback><oops", "broken.xml", "text/xml"),
        }
    }


def _mailbox(db: Session, app: App, server: FakeImap, **over: object) -> DmarcMailbox:
    body = {
        "host": "127.0.0.1",
        "port": server.port,
        "username": server.user,
        "password": server.password,
        "folder": "DMARC",
        **over,
    }
    row = dmarc.store(db, app, body)
    db.commit()
    return row


def _job(db: Session, app: App, kind: str = dmarc.READ_KIND) -> Job:
    job = Job(kind=kind, payload={"app_id": app.id})
    db.add(job)
    db.commit()
    return job


def _read(
    db: Session, app: App, server: FakeImap, now: datetime = NOW, ctx: ssl.SSLContext | None = None
) -> None:
    context = ctx or server.client_context()
    run_dmarc_read(
        db,
        _job(db, app),
        opener=lambda host, port: connect(host, port, context=context),
        namer=Namer(lambda name, rtype: NAMES.get((name, rtype), [])),
        now=now,
    )


def _open(db: Session, app: App) -> dict[str, Finding]:
    rows = db.query(Finding).filter_by(app_id=app.id, source=say.SOURCE, status="open")
    return {f.check_id: f for f in rows}


def test_a_read_stores_each_report_once_and_never_changes_the_mailbox(
    db: Session, allow_local: None
) -> None:
    app = add_app(db, "harborgoods")
    with FakeImap(folders=_folders()) as server:
        box = _mailbox(db, app, server)
        _read(db, app, server)
        db.refresh(box)
        assert (box.read_status, box.read_error, box.read_new) == ("ok", "", 1)
        assert box.last_uid == 15 and box.uid_validity == server.uidvalidity
        reports = db.query(DmarcReport).filter_by(app_id=app.id).all()
        assert [(r.org, r.domain, r.policy) for r in reports] == [
            ("google.com", "harborgoods.example", "quarantine")
        ]
        assert len(reports[0].report_id) == 40  # a hash of the id, never the id itself
        assert reports[0].report_id != "17000000000000000001"
        records = {r.source_ip: r for r in db.query(DmarcRecord).filter_by(app_id=app.id)}
        assert len(records) == 5
        assert records["209.85.220.41"].hostname == "mail-ed1-f41.google.com"
        assert records["209.85.220.41"].service == "Google Workspace"
        assert records["185.220.101.43"].hostname == ""  # its reverse name didn't point back
        assert records["192.161.150.7"].service == "Zendesk"  # from its DKIM signature
        stored = repr([vars(r) for r in records.values()]) + repr([vars(r) for r in reports])
        assert "@" not in stored and "Aggregate report" not in stored
        # Nothing was marked seen, moved or deleted.
        assert "EXAMINE" in server.commands and "SELECT" not in server.commands
        assert not {"STORE", "UID STORE", "EXPUNGE", "UID MOVE", "CREATE"} & set(server.commands)
        assert set(server.folders["DMARC"]) == {11, 12, 13, 14, 15}
        # A second read finds nothing new.
        fetched = server.commands.count("UID FETCH")
        _read(db, app, server)
        assert server.commands.count("UID FETCH") == fetched
        db.refresh(box)
        assert box.read_new == 0 and db.query(DmarcReport).count() == 1


def test_the_rows_become_issues_and_unknown_senders_alert_only_when_asked(
    db: Session, allow_local: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.services.alerts.DEFAULT_OFF", frozenset())  # medium issues alert
    quiet = add_app(db, "harborgoods")
    loud = add_app(db, "loud")
    with FakeImap(folders=_folders()) as server:
        _mailbox(db, quiet, server, alert_unknown=False)
        _read(db, quiet, server)
    found = _open(db, quiet)
    assert set(found) == {say.UNKNOWN, say.DKIM_UNALIGNED}
    unknown = found[say.UNKNOWN]
    assert unknown.title == "Unknown servers send mail as harborgoods.example"
    assert unknown.evidence["listed"][0]["sender"] == "185.220.101.43"
    assert found[say.DKIM_UNALIGNED].location == "harborgoods.example#zendesk"
    alerted = {a.finding_id for a in db.query(Alert).filter_by(app_id=quiet.id)}
    assert unknown.id not in alerted
    # The other app asks for the alert (and its reports name its own domain).
    xml = GOOGLE.replace(b"harborgoods.example", b"loud.example")
    with FakeImap(folders={"DMARC": {1: _mail(_zipped(xml), "r.zip")}}) as server:
        _mailbox(db, loud, server)
        _read(db, loud, server)
    loud_unknown = _open(db, loud)[say.UNKNOWN]
    assert loud_unknown.id in {a.finding_id for a in db.query(Alert).filter_by(app_id=loud.id)}


def test_move_read_reports_moves_only_this_domains_reports(db: Session, allow_local: None) -> None:
    app = add_app(db, "harborgoods")
    with FakeImap(folders=_folders()) as server:
        _mailbox(db, app, server, move_done=True)
        _read(db, app, server)
        assert "SELECT" in server.commands
        assert set(server.folders["DMARC/Done"]) == {11, 13}
        # Not reports, or another domain's: left where they were.
        assert set(server.folders["DMARC"]) == {12, 14, 15}
        assert "EXPUNGE" not in server.commands


def test_a_failing_mailbox_says_why_and_keeps_its_place(db: Session, allow_local: None) -> None:
    app = add_app(db, "harborgoods")
    with FakeImap(folders=_folders()) as server:
        box = _mailbox(db, app, server)
        box.password_enc = dmarc.encrypt("wrong-password")
        db.commit()
        _read(db, app, server)
        db.refresh(box)
        assert box.read_status == "failed" and "user name or password" in box.read_error
        assert "wrong-password" not in box.read_error and box.last_uid == 0
        ctx = server.client_context()
    _read(db, app, server, ctx=ctx)  # the server is gone now
    db.refresh(box)
    assert box.read_status == "failed" and box.read_error.startswith("127.0.0.1")


def test_a_new_folder_version_starts_over(db: Session, allow_local: None) -> None:
    app = add_app(db, "harborgoods")
    with FakeImap(folders=_folders()) as server:
        box = _mailbox(db, app, server)
        box.uid_validity, box.last_uid = 7, 500
        db.commit()
        _read(db, app, server)
        db.refresh(box)
        assert box.last_uid == 15 and db.query(DmarcReport).count() == 1


def test_test_the_connection(db: Session, allow_local: None) -> None:
    app = add_app(db, "harborgoods")
    with FakeImap(folders=_folders()) as server:
        box = _mailbox(db, app, server)
        opener = lambda host, port: connect(host, port, context=server.client_context())  # noqa: E731
        run_dmarc_test(db, _job(db, app, dmarc.TEST_KIND), opener=opener)
        db.refresh(box)
        assert (box.test_status, box.test_message) == ("ok", "Connected: 5 mails in DMARC")
        box.folder = "Missing"
        db.commit()
        run_dmarc_test(db, _job(db, app, dmarc.TEST_KIND), opener=opener)
        db.refresh(box)
        assert box.test_status == "failed" and "Missing" in box.test_message
    assert db.query(DmarcReport).count() == 0  # a test reads nothing


def test_queue_due_picks_a_due_mailbox_of_an_open_app(db: Session, allow_local: None) -> None:
    app = add_app(db, "harborgoods")
    paused = add_app(db, "paused")
    with FakeImap() as server:
        box = _mailbox(db, app, server)
        _mailbox(db, paused, server)
    paused.status = "paused"
    box.read_at = NOW
    db.commit()
    queue_due_dmarc(db, now=NOW)
    assert db.query(Job).filter_by(kind=dmarc.READ_KIND).count() == 0  # read just now
    queue_due_dmarc(db, now=datetime(2026, 11, 21, 10, 1, tzinfo=UTC))
    jobs = db.query(Job).filter_by(kind=dmarc.READ_KIND).all()
    assert [j.payload["app_id"] for j in jobs] == [app.id]
    queue_due_dmarc(db, now=datetime(2026, 11, 21, 10, 1, tzinfo=UTC))
    assert db.query(Job).filter_by(kind=dmarc.READ_KIND).count() == 1  # one at a time


def test_the_light_worker_runs_both_jobs(db: Session, allow_local: None) -> None:
    from worker import light
    from worker.main import run_one

    assert {dmarc.READ_KIND, dmarc.TEST_KIND} <= light.LIGHT_KINDS
    app = add_app(db, "harborgoods")
    with FakeImap() as server:
        box = _mailbox(db, app, server)
        _job(db, app)
        # The real connection checks the certificate, which the fake server's isn't signed for.
        assert run_one(db, kinds=light.LIGHT_KINDS)
    db.refresh(box)
    assert box.read_status == "failed" and "certificate" in box.read_error
