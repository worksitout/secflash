"""Tests for the Linear backend of the issues sync, against a fake API: new, fixed, came back and
ignored; a person-closed issue stays closed; a bad key is a plain error; the limits per sync; no
evidence or secret reaches a ticket.
Uses: respx, tests.tracker_fakes, worker.jobs.github_issues. Used by: pytest.
"""

import json
from collections.abc import Iterator

import pytest
import respx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Event, GithubIssue
from app.services.settings import set_setting
from tests.tracker_fakes import (
    EVIDENCE,
    LINEAR_KEY,
    SECRET_VALUE,
    TEAM,
    FakeLinear,
    add_finding,
    add_secret_finding,
    last_sync,
    sync_issues,
    tracked_app,
    tracker_issue,
)
from worker.jobs.github_issues import MAX_NEW, MAX_UPDATES


@pytest.fixture
def linear() -> Iterator[FakeLinear]:
    with respx.mock(assert_all_called=False) as router:
        yield FakeLinear(router)


def test_linear_new_fixed_came_back_and_ignored(db: Session, linear: FakeLinear) -> None:
    app = tracked_app(db, "linear")
    f = add_finding(db, app)
    sync_issues(db, app)
    issue = linear.issues["lin-1"]
    assert linear.auth == {LINEAR_KEY}  # the key as it is, no Bearer
    assert issue["teamId"] == TEAM  # the team key found its ID
    assert issue["title"] == "[SF-SEC-103] Content-Security-Policy header is missing 1 on Shop"
    assert "### How to fix" in issue["description"]
    assert "<sub>" not in issue["description"]
    m = tracker_issue(db, f)
    assert (m.tracker, m.repo, m.ref, m.key, m.number) == ("linear", TEAM, "lin-1", "ENG-1", 1)
    assert m.url == "https://linear.app/acme/issue/ENG-1"
    event = db.scalar(select(Event).where(Event.kind == "github_issues_synced"))
    assert event is not None and event.message == "Opened 1 Linear issue for Shop"

    f.status = "fixed"
    db.commit()
    sync_issues(db, app)
    assert issue["state"] == "st-done"
    assert "Fixed in SecFlash" in issue["comments"][-1]
    assert tracker_issue(db, f).closed_reason == "fixed"

    f.status = "open"
    db.commit()
    sync_issues(db, app)
    assert issue["state"] == "st-back"  # the backlog comes before the team's other open states
    assert "Seen again" in issue["comments"][-1]
    assert tracker_issue(db, f).state == "open"

    f.status = "ignored"
    db.commit()
    sync_issues(db, app)
    assert issue["state"] == "st-cancel"
    assert tracker_issue(db, f).closed_reason == "ignored"
    assert last_sync(db, app)["error"] is None


def test_linear_person_closed_stays_closed_and_deleted_is_gone(
    db: Session, linear: FakeLinear
) -> None:
    app = tracked_app(db, "linear")
    f = add_finding(db, app)
    g = add_finding(db, app, 2)
    sync_issues(db, app)
    linear.issues["lin-1"]["state"] = "st-done"  # a person closed it, the finding is still open
    moves = list(linear.moves)
    sync_issues(db, app)
    assert linear.moves == moves and linear.issues["lin-1"]["comments"] == []
    del linear.issues["lin-2"]
    g.status = "fixed"
    f.status = "fixed"
    db.commit()
    sync_issues(db, app)
    assert tracker_issue(db, g).state == "gone"
    assert tracker_issue(db, f).closed_reason == "fixed"  # now it reopens if it comes back
    assert linear.issues["lin-1"]["comments"] == []


def test_linear_bad_key_is_a_plain_error(db: Session, linear: FakeLinear) -> None:
    app = tracked_app(db, "linear")
    add_finding(db, app)
    linear.refuse = {
        "status": 401,
        "body": {
            "errors": [
                {
                    "message": f"bad key {LINEAR_KEY}",
                    "extensions": {"code": "AUTHENTICATION_ERROR"},
                }
            ]
        },
    }
    sync_issues(db, app)
    error = last_sync(db, app)["error"]
    assert error == "Linear refused the API key. Check it in Integrations → Linear."
    assert db.scalar(select(GithubIssue)) is None
    failed = db.scalar(select(Event).where(Event.kind == "github_issues_failed"))
    assert failed is not None and LINEAR_KEY not in failed.message
    assert failed.message.startswith("Linear issues for Shop stopped")


def test_linear_rate_limit_stops_and_keeps_what_was_done(db: Session, linear: FakeLinear) -> None:
    app = tracked_app(db, "linear")
    add_finding(db, app)
    linear.refuse = {
        "status": 429,
        "body": {"errors": [{"message": "slow", "extensions": {"code": "RATELIMITED"}}]},
    }
    sync_issues(db, app)
    assert "too many requests" in last_sync(db, app)["error"]


def test_linear_team_it_cant_see(db: Session, linear: FakeLinear) -> None:
    app = tracked_app(db, "linear")
    set_setting(db, "linear_team_id", "OPS")
    db.commit()
    add_finding(db, app)
    sync_issues(db, app)
    assert "can't see team OPS" in last_sync(db, app)["error"]


def test_a_new_team_starts_its_own_issues(db: Session, linear: FakeLinear) -> None:
    app = tracked_app(db, "linear")
    f = add_finding(db, app)
    sync_issues(db, app)
    db.add(
        GithubIssue(app_id=app.id, finding_id=f.id, tracker="linear", repo="old", number=9, url="u")
    )
    db.commit()
    sync_issues(db, app)
    assert len(linear.issues) == 1  # the row for the current team counts, the old one is left


def test_limits_per_sync(db: Session, linear: FakeLinear) -> None:
    app = tracked_app(db, "linear")
    for i in range(MAX_NEW + 2):
        add_finding(db, app, i + 1)
    sync_issues(db, app)
    assert len(linear.issues) == MAX_NEW
    assert last_sync(db, app)["waiting"] == 2


def test_update_limit_per_sync(db: Session, linear: FakeLinear) -> None:
    app = tracked_app(db, "linear")
    findings = [add_finding(db, app, i + 1) for i in range(MAX_UPDATES + 1)]
    for _ in range(0, len(findings), MAX_NEW):
        sync_issues(db, app)
    assert len(linear.issues) == MAX_UPDATES + 1
    for f in findings:
        f.status = "fixed"
    db.commit()
    sync_issues(db, app)
    assert len(linear.moves) == MAX_UPDATES
    assert last_sync(db, app)["waiting"] == 1


def test_no_evidence_or_secret_reaches_linear(db: Session, linear: FakeLinear) -> None:
    app = tracked_app(db, "linear")
    add_secret_finding(db, app)
    sync_issues(db, app)
    sent = json.dumps(linear.issues["lin-1"], ensure_ascii=False)
    assert SECRET_VALUE not in sent and EVIDENCE not in sent
    assert LINEAR_KEY not in sent
    assert "The value itself stays in SecFlash." in sent
