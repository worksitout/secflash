"""Tests for the daily newest-version job: it asks npm and PyPI for app packages only, sends package
names and no versions, keeps the licence each lists per version in use (the newest version's from
the same answer, an older npm version's from the package's registry document, asked once), keeps
the last answer on a failure, stops on a rate limit, skips what is fresh, runs at most daily, can
be turned off, drops rows no app uses and stays in the light worker.
Uses: respx, worker.jobs.threats.latest, app.models, app.services.schedules, tests.threat_fakes.
Used by: pytest.
"""

from datetime import timedelta

import httpx
import pytest
import respx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import InventoryItem, Job, PackageLatest
from app.services import schedules
from tests.threat_fakes import add_app
from worker import light
from worker.jobs.threats import latest

NPM = "https://registry.npmjs.org"
PYPI = "https://pypi.org/pypi"


def item(db: Session, source_id: int, name: str, ecosystem: str = "npm", **over: object) -> None:
    fields: dict[str, object] = {
        "source_type": "app_sbom",
        "source_id": source_id,
        "ecosystem": ecosystem,
        "name": name,
        "version": "1.0.0",
    }
    db.add(InventoryItem(**{**fields, **over}))
    db.commit()


def rows(db: Session) -> dict[tuple[str, str], str]:
    return {(r.ecosystem, r.name): r.latest for r in db.scalars(select(PackageLatest))}


@respx.mock
def test_reads_npm_and_pypi_with_the_name_only(db: Session) -> None:
    app = add_app(db)
    item(db, app.id, "lodash")
    item(db, app.id, "@babel/core")
    item(db, app.id, "Flask_Login", "PyPI", version="0.6.3")
    a = respx.get(f"{NPM}/lodash/latest").respond(json={"version": "4.17.21", "license": "MIT"})
    b = respx.get(f"{NPM}/%40babel%2Fcore/latest").respond(json={"version": "8.1.0"})
    info = {"version": "0.6.3", "license": "MIT"}
    c = respx.get(f"{PYPI}/flask-login/json").respond(json={"info": info})
    # The versions in use that are not the newest: read from the package's registry document.
    old = {"versions": {"1.0.0": {"license": "ISC"}, "4.17.21": {"license": "MIT"}}}
    d = respx.get(f"{NPM}/lodash").respond(json=old)
    e = respx.get(f"{NPM}/%40babel%2Fcore").respond(json={"versions": {"1.0.0": {}}})

    latest.run_latest(db)

    assert rows(db) == {
        ("npm", "lodash"): "4.17.21",
        ("npm", "@babel/core"): "8.1.0",
        ("PyPI", "Flask_Login"): "0.6.3",
    }
    for route in (a, b, c, d, e):
        request = route.calls.last.request
        assert "1.0.0" not in str(request.url)
        assert request.content == b""
        assert request.method == "GET"
        assert "shop" not in str(request.headers).lower()
    # The licence of the version in use, never the newest version's for an older one.
    assert latest.known_licences(db) == {
        ("npm", "lodash"): {"1.0.0": "ISC"},
        ("PyPI", "Flask_Login"): {"0.6.3": "MIT"},
    }
    # Asked once: the next run reads the newest version only.
    db.query(PackageLatest).update({"checked_at": utcnow() - timedelta(days=2)})
    db.commit()
    latest.run_latest(db)
    assert d.call_count == 1 and e.call_count == 1 and a.call_count == 2


@respx.mock
def test_an_older_pypi_version_has_no_licence_and_a_missing_document_is_asked_again(
    db: Session,
) -> None:
    app = add_app(db)
    item(db, app.id, "flask", "PyPI")
    item(db, app.id, "lodash")
    info = {"version": "3.1.0", "license": "GPL-3.0-only"}
    respx.get(f"{PYPI}/flask/json").respond(json={"info": info})
    respx.get(f"{NPM}/lodash/latest").respond(json={"version": "4.17.21", "license": "MIT"})
    doc = respx.get(f"{NPM}/lodash").respond(500)
    latest.run_latest(db)
    assert latest.known_licences(db) == {}
    db.query(PackageLatest).update({"checked_at": utcnow() - timedelta(days=2)})
    db.commit()
    doc.respond(json={"versions": {"1.0.0": {"license": "MIT"}}})
    latest.run_latest(db)
    assert latest.known_licences(db) == {("npm", "lodash"): {"1.0.0": "MIT"}}


@pytest.mark.parametrize(
    ("info", "licence"),
    [
        ({"license_expression": "Apache-2.0", "license": "see LICENSE"}, "Apache-2.0"),
        ({"license": "LGPL with exceptions"}, "LGPL with exceptions"),
        # A whole licence text in the field says nothing short: the classifiers do.
        (
            {
                "license": "Copyright (c) 2020\n\nPermission is hereby granted",
                "classifiers": [
                    "Programming Language :: Python :: 3",
                    "License :: OSI Approved",
                    "License :: OSI Approved :: GNU General Public License v3 (GPLv3)",
                ],
            },
            "GNU General Public License v3 (GPLv3)",
        ),
        (
            {
                "classifiers": [
                    "License :: OSI Approved :: MIT License",
                    "License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)",
                ]
            },
            "MIT License AND Mozilla Public License 2.0 (MPL 2.0)",
        ),
        ({"license": "x" * 500}, ""),
        ({}, ""),
    ],
)
def test_pypi_licence_is_what_the_package_states(info: dict[str, object], licence: str) -> None:
    assert latest.pypi_licence(info) == licence


@respx.mock
def test_a_licence_that_is_no_short_line_is_left_out(db: Session) -> None:
    item(db, add_app(db).id, "lodash", version="4.17.21")
    odd = {"version": "4.17.21", "license": "MIT\n" + "text " * 400}
    respx.get(f"{NPM}/lodash/latest").respond(json=odd)
    latest.run_latest(db)
    assert rows(db) == {("npm", "lodash"): "4.17.21"}
    assert latest.known_licences(db) == {}


@respx.mock
def test_only_app_packages_of_npm_and_pypi_are_asked_about(db: Session) -> None:
    app = add_app(db)
    item(db, app.id, "gin", "Go")
    item(db, 7, "openssl", "Debian:12", source_type="server_package", exposure="server")
    latest.run_latest(db)
    assert not respx.calls
    assert rows(db) == {}


@respx.mock
def test_a_private_name_is_remembered_as_unknown(db: Session) -> None:
    item(db, add_app(db).id, "@acme/private")
    respx.get(f"{NPM}/%40acme%2Fprivate/latest").respond(404)
    latest.run_latest(db)
    assert rows(db) == {("npm", "@acme/private"): ""}


@respx.mock
def test_a_failed_read_keeps_the_last_answer(db: Session) -> None:
    item(db, add_app(db).id, "lodash")
    db.add(
        PackageLatest(
            ecosystem="npm",
            name="lodash",
            latest="4.17.20",
            checked_at=utcnow() - timedelta(days=2),
        )
    )
    db.commit()
    respx.get(f"{NPM}/lodash/latest").mock(side_effect=httpx.ConnectError("down"))
    latest.run_latest(db)
    assert rows(db) == {("npm", "lodash"): "4.17.20"}


@respx.mock
def test_an_answer_that_makes_no_sense_changes_nothing(db: Session) -> None:
    item(db, add_app(db).id, "lodash")
    respx.get(f"{NPM}/lodash/latest").respond(json={"version": "x" * 500})
    latest.run_latest(db)
    assert rows(db) == {}


@respx.mock
def test_a_rate_limit_stops_the_run(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(latest, "THREADS", 1)
    monkeypatch.setattr(latest, "BATCH", 1)
    app = add_app(db)
    item(db, app.id, "aaa")
    item(db, app.id, "bbb")
    first = respx.get(f"{NPM}/aaa/latest").respond(429)
    second = respx.get(f"{NPM}/bbb/latest").respond(json={"version": "1.0.0"})
    latest.run_latest(db)
    assert first.called
    assert not second.called


def test_fresh_rows_are_skipped_and_oldest_go_first(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = utcnow()
    app = add_app(db)
    for name, age in (("fresh", 1), ("old", 30), ("older", 60)):
        item(db, app.id, name)
        db.add(
            PackageLatest(
                ecosystem="npm",
                name=name,
                latest="1.0.0",
                checked_at=now - timedelta(hours=age),
            )
        )
    item(db, app.id, "unseen")
    db.commit()
    assert latest.due_names(db, now) == [
        ("npm", "unseen"),
        ("npm", "older"),
        ("npm", "old"),
    ]
    monkeypatch.setattr(latest, "MAX_PER_RUN", 1)
    assert latest.due_names(db, now) == [("npm", "unseen")]


@respx.mock
def test_rows_no_app_uses_any_more_go(db: Session) -> None:
    item(db, add_app(db).id, "lodash", version="4.17.21")
    db.add(PackageLatest(ecosystem="npm", name="gone", latest="1.0.0", checked_at=utcnow()))
    db.commit()
    respx.get(f"{NPM}/lodash/latest").respond(json={"version": "4.17.21"})
    latest.run_latest(db)
    assert set(rows(db)) == {("npm", "lodash")}


def queued(db: Session) -> int:
    return len(list(db.scalars(select(Job).where(Job.kind == latest.KIND))))


def test_queued_once_a_day(db: Session) -> None:
    now = utcnow()
    item(db, add_app(db).id, "lodash")
    latest.queue_due_latest(db, now=now)
    latest.queue_due_latest(db, now=now)
    assert queued(db) == 1
    db.query(Job).delete()
    schedules.note_latest_check(db, now)
    db.commit()
    latest.queue_due_latest(db, now=now + timedelta(hours=23))
    assert queued(db) == 0
    latest.queue_due_latest(db, now=now + timedelta(hours=25))
    assert queued(db) == 1


def test_not_queued_without_packages_or_when_turned_off(db: Session) -> None:
    latest.queue_due_latest(db)
    assert queued(db) == 0
    item(db, add_app(db).id, "lodash")
    schedules.save(db, schedules.LATEST, 0)
    db.commit()
    latest.queue_due_latest(db)
    assert queued(db) == 0


def test_never_more_often_than_daily(db: Session) -> None:
    with pytest.raises(schedules.ScheduleInvalid):
        schedules.save(db, schedules.LATEST, 60)


def test_runs_on_the_light_worker() -> None:
    assert latest.KIND in light.LIGHT_KINDS
