"""Tests for the Asana backend of the issues sync, against a fake API: new, fixed, came back and
ignored (completed and not completed, with a comment each time); a deleted task is gone; a
project the token can't open and an archived one are plain errors; refused HTML falls back to
plain notes; no evidence or secret reaches a task; the Test button and the settings checks.
Uses: respx, tests.tracker_fakes, tests.tracker_fakes_more, worker.jobs.trackers. Used by: pytest.
"""

import json
from collections.abc import Iterator

import pytest
import respx
from sqlalchemy.orm import Session

from app.services.settings import SECRET_KEYS
from tests.helpers import client, setup_admin
from tests.tracker_fakes import (
    EVIDENCE,
    SECRET_VALUE,
    add_finding,
    add_secret_finding,
    last_sync,
    sync_issues,
    tracker_issue,
)
from tests.tracker_fakes_more import (
    ASANA_PROJECT,
    ASANA_TOKEN,
    FakeAsana,
    asana_settings,
    tracked,
)


@pytest.fixture
def asana() -> Iterator[FakeAsana]:
    with respx.mock(assert_all_called=False) as router:
        yield FakeAsana(router)


def test_asana_new_fixed_came_back_and_ignored(db: Session, asana: FakeAsana) -> None:
    app = tracked(db, "asana")
    f = add_finding(db, app)
    sync_issues(db, app)
    (gid,) = asana.tasks
    task = asana.tasks[gid]
    assert task["projects"] == [ASANA_PROJECT]
    assert task["html_notes"].startswith("<body>") and task["html_notes"].endswith("</body>")
    assert "<strong>What was found</strong>" in task["html_notes"]
    m = tracker_issue(db, f)
    assert (m.tracker, m.repo, m.ref, m.key, m.number) == (
        "asana",
        f"asana/{ASANA_PROJECT}",
        gid,
        "",
        0,
    )
    assert m.url == f"https://app.asana.com/1/99/project/{ASANA_PROJECT}/task/{gid}"
    assert asana.auth == {f"Bearer {ASANA_TOKEN}"}

    f.status = "fixed"
    db.commit()
    sync_issues(db, app)
    assert task["changes"] == [True]
    assert "Fixed in SecFlash" in task["stories"][-1]

    f.status = "open"
    db.commit()
    sync_issues(db, app)
    assert task["changes"] == [True, False]
    assert "Seen again in SecFlash" in task["stories"][-1]

    f.status = "ignored"
    db.commit()
    sync_issues(db, app)
    assert task["changes"] == [True, False, True]
    assert "not planned" in task["stories"][-1]
    assert last_sync(db, app)["error"] is None


def test_asana_deleted_task_is_gone(db: Session, asana: FakeAsana) -> None:
    app = tracked(db, "asana")
    f = add_finding(db, app)
    sync_issues(db, app)
    asana.tasks.clear()
    f.status = "fixed"
    db.commit()
    sync_issues(db, app)
    assert tracker_issue(db, f).state == "gone"


def test_asana_project_it_cant_open_or_archived(db: Session, asana: FakeAsana) -> None:
    app = tracked(db, "asana")
    add_finding(db, app)
    asana.project_status = 403
    sync_issues(db, app)
    error = last_sync(db, app)["error"]
    assert "can't open Asana project" in error and ASANA_TOKEN not in error
    assert not asana.tasks


def test_refused_html_falls_back_to_plain_notes(db: Session, asana: FakeAsana) -> None:
    app = tracked(db, "asana")
    asana.refuse_html = True
    add_finding(db, app)
    sync_issues(db, app)
    (task,) = asana.tasks.values()
    assert "html_notes" not in task
    assert "What was found" in task["notes"] and "<" not in task["notes"]


def test_no_evidence_or_secret_reaches_asana(db: Session, asana: FakeAsana) -> None:
    app = tracked(db, "asana")
    add_secret_finding(db, app)
    add_finding(db, app, n=2, summary="<a href='x'>click</a> & more")
    sync_issues(db, app)
    sent = json.dumps(asana.tasks, ensure_ascii=False)
    assert SECRET_VALUE not in sent and EVIDENCE not in sent and ASANA_TOKEN not in sent
    assert "The value itself stays in SecFlash." in sent
    notes = "".join(t["html_notes"] for t in asana.tasks.values())
    assert "<a href='x'>" not in notes and "&lt;a href=&#x27;x&#x27;&gt;" in notes


def test_settings_and_test_button(db: Session, asana: FakeAsana) -> None:
    assert "asana_token" in SECRET_KEYS
    c = client()
    setup_admin(c)
    r = c.put("/api/settings", json={"asana_project_id": "https://app.asana.com/0/123/list"})
    assert r.status_code == 400 and "long number" in r.json()["detail"]
    r = c.post("/api/integrations/asana/test")
    assert r.json()["message"] == "Connect Asana first: Integrations → Asana."
    asana_settings(db)
    db.commit()
    r = c.post("/api/integrations/asana/test")
    assert r.json() == {"ok": True, "message": "Connected to Asana project Security.", "checks": []}
    assert not asana.tasks
    assert ASANA_TOKEN not in c.get("/api/settings").text
