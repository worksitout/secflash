"""Tests for merging the rows stored per place into a leaked key's one row: seven old rows become
two, the oldest of each key keeps its history, notes, status and assignee, the rest go without
leaving anything behind, and the save that follows writes no "fixed" or "new" event and no alert.

Uses: app.services (finding_adopt, findings), worker.jobs.code_secrets, the db fixture.
Used by: pytest.
"""

from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Alert, App, Event, Finding, FindingEvent, FindingNote, GithubIssue, User
from app.services.finding_adopt import adopt_places
from app.services.findings import record_results
from app.services.projects import default_project
from core.findings import FindingIn
from worker.jobs import code_secrets

REPO = "me/shop"
SOURCE = "code_scan"
C1 = "a" * 40
K1, K2 = "1111aaaa2222bbbb", "3333cccc4444dddd"
PLACES = [
    ("src/ai.ts", 3),
    ("src/ai.ts", 9),
    ("src/ai.ts", 20),
    ("src/ai.ts", 31),
    (".env.example", 2),
    ("scripts/seed.ts", 5),
    ("docs/setup.md", 12),
]
IDS = [K1, K1, K1, K1, K2, K2, K2]


def _app(db: Session, host: str = "x.example") -> App:
    app = App(project_id=default_project(db).id, name="shop", url=f"https://{host}", repo=REPO)
    app.host = host
    db.add(app)
    db.flush()
    return app


def _report(places: list[tuple[str, int]] = PLACES) -> list[dict[str, Any]]:
    return [
        {"RuleID": "openai-api-key", "File": file, "Commit": C1, "StartLine": line, "Date": "2026"}
        for file, line in places
    ]


def _old_rows(db: Session, app: App) -> list[Finding]:
    """What a scan before grouping stored: one open row per place, the first the oldest."""
    old = code_secrets.gitleaks_findings(_report(), REPO, [True] * 7)
    record_results(db, app, SOURCE, old)
    rows = list(db.scalars(select(Finding).where(Finding.app_id == app.id).order_by(Finding.id)))
    assert len(rows) == 7
    for n, row in enumerate(rows):
        row.first_seen = utcnow() - timedelta(days=30 - n)
    db.flush()
    return rows


def _grouped(states: list[bool | None] | None = None) -> list[FindingIn]:
    return code_secrets.gitleaks_findings(
        _report(), REPO, states or [True] * 7, None, IDS, cap=None
    )


def _events(db: Session, kinds: tuple[str, ...]) -> int:
    return len(list(db.scalars(select(Event).where(Event.kind.in_(kinds)))))


def test_seven_rows_per_place_become_two_per_key(db: Session) -> None:
    app = _app(db)
    rows = _old_rows(db, app)
    first_key, second_key = rows[0], rows[4]
    user = User(email="a@example.com", name="A", password_hash="x", totp_secret_enc="x")
    db.add(user)
    db.flush()
    # History on the rows: a note and an assignee on the oldest, a note, a tracker issue and an
    # alert on one that goes, and a row a person ignored.
    first_key.assignee_id = user.id
    db.add(FindingNote(finding_id=first_key.id, user_id=user.id, body="rotating on Monday"))
    db.add(FindingNote(finding_id=rows[2].id, user_id=user.id, body="same key as line 3"))
    db.add(
        GithubIssue(app_id=app.id, finding_id=rows[1].id, repo=REPO, number=7, url="https://x/7")
    )
    db.add(
        GithubIssue(app_id=app.id, finding_id=rows[3].id, repo=REPO, number=8, url="https://x/8")
    )
    alert = Alert(kind="new_critical", title="t", app_id=app.id, finding_id=rows[1].id)
    alert.finding_ids = [rows[1].id, rows[2].id, second_key.id]
    alert.delivery = {}
    db.add(alert)
    rows[5].status = "ignored"
    rows[5].ignored_reason = "test key"
    db.flush()
    new_before = _events(db, ("new_issue",))
    alerts_before = len(list(db.scalars(select(Alert))))
    events_before = {
        f.id: [
            e.kind for e in db.scalars(select(FindingEvent).where(FindingEvent.finding_id == f.id))
        ]
        for f in (first_key, second_key)
    }

    items = _grouped()
    assert adopt_places(db, app, SOURCE, items) == 5
    out = record_results(db, app, SOURCE, code_secrets.cap_places(items))

    left = list(db.scalars(select(Finding).where(Finding.app_id == app.id).order_by(Finding.id)))
    assert [f.id for f in left] == [first_key.id, second_key.id]  # the oldest of each key
    assert [f.location for f in left] == [f"{REPO}#key:{K1}", f"{REPO}#key:{K2}"]
    assert [f.fingerprint for f in left] == [i.fingerprint(app.id) for i in items]
    assert [f.status for f in left] == ["open", "open"]
    assert left[0].title == "A openai-api-key was committed in 4 places"
    assert left[0].evidence["places_count"] == 4 and left[1].evidence["places_count"] == 3
    # Nothing new, nothing fixed, nothing came back: the two rows are simply still open.
    assert not out.new and not out.fixed and not out.came_back and not out.worsened
    assert [f.id for f in out.still_open] == [first_key.id, second_key.id]
    assert _events(db, ("new_issue",)) == new_before
    assert _events(db, ("issue_fixed", "issue_came_back")) == 0
    assert len(list(db.scalars(select(Alert)))) == alerts_before
    # The kept rows keep their history, first-seen date and assignee; no event was added.
    for f in left:
        kinds = [
            e.kind for e in db.scalars(select(FindingEvent).where(FindingEvent.finding_id == f.id))
        ]
        assert kinds == events_before[f.id] == ["first_seen"]
    assert left[0].assignee_id == user.id
    assert left[0].first_seen < left[1].first_seen
    # Notes of the removed rows moved along; one tracker issue per place it lives in moved too.
    notes = db.scalars(select(FindingNote).order_by(FindingNote.id)).all()
    assert [(n.finding_id, n.body) for n in notes] == [
        (first_key.id, "rotating on Monday"),
        (first_key.id, "same key as line 3"),
    ]
    issues = db.scalars(select(GithubIssue)).all()
    assert [(i.finding_id, i.number) for i in issues] == [(first_key.id, 7)]
    db.refresh(alert)
    assert alert.finding_id == first_key.id
    assert alert.finding_ids == [first_key.id, second_key.id]
    # No row is left pointing at a finding that is gone.
    ids = {f.id for f in left}
    assert {e.finding_id for e in db.scalars(select(FindingEvent))} <= ids

    # The next scan finds the rows by their fingerprint: nothing to adopt, nothing changes.
    assert adopt_places(db, app, SOURCE, _grouped()) == 0
    out = record_results(db, app, SOURCE, _grouped())
    assert not out.new and not out.fixed and len(out.still_open) == 2


def test_status_of_the_merged_row(db: Session) -> None:
    app = _app(db)
    rows = _old_rows(db, app)
    # Key one: the oldest row was ignored by a person, another place is still open -> open.
    rows[0].status = "ignored"
    rows[0].ignored_reason = "false alarm"
    # Key two: every place ignored -> stays ignored, with its reason.
    for row in rows[4:]:
        row.status = "ignored"
        row.ignored_reason = "test key"
    # A medium row merged into a key that is critical must not read as "got worse".
    rows[0].severity = "medium"
    db.flush()
    items = _grouped()
    adopt_places(db, app, SOURCE, items)
    out = record_results(db, app, SOURCE, items)
    one, two = db.scalars(select(Finding).where(Finding.app_id == app.id).order_by(Finding.id))
    assert (one.id, one.status, one.ignored_reason) == (rows[0].id, "open", "")
    assert (two.id, two.status, two.ignored_reason) == (rows[4].id, "ignored", "test key")
    assert not out.new and not out.fixed and not out.worsened and not out.came_back


def test_only_matching_rows_are_adopted(db: Session) -> None:
    app = _app(db)
    other = _app(db, "y.example")
    rows = _old_rows(db, app)
    # Another app's row for the same place, another check's row and a row of a place that is in
    # no finding any more are not touched by the merge.
    old = code_secrets.gitleaks_findings(_report([("src/ai.ts", 3)]), REPO, [True])
    record_results(db, other, SOURCE, old)
    stale = code_secrets.gitleaks_findings(_report([("gone.ts", 1)]), REPO, [True])
    record_results(
        db, app, SOURCE, [*code_secrets.gitleaks_findings(_report(), REPO, [True] * 7), *stale]
    )
    # A leak whose key can't be read stays in the old shape and is reported again as itself.
    items = code_secrets.gitleaks_findings(
        _report(), REPO, [True] * 7, None, [K1, None, K1, K1, *IDS[4:]]
    )
    assert adopt_places(db, app, SOURCE, items) == 4
    out = record_results(db, app, SOURCE, items)
    mine = list(db.scalars(select(Finding).where(Finding.app_id == app.id).order_by(Finding.id)))
    assert [f.id for f in mine if f.status == "open"] == [rows[0].id, rows[1].id, rows[4].id]
    assert mine[1].location == f"{REPO}/src/ai.ts#{C1[:12]}:9"  # the unread one, unchanged
    # The stale place really is gone from the scan: that one is honestly fixed.
    assert [f.evidence["file"] for f in out.fixed] == ["gone.ts"] and not out.new
    theirs = db.scalars(select(Finding).where(Finding.app_id == other.id)).one()
    assert theirs.location == f"{REPO}/src/ai.ts#{C1[:12]}:3" and theirs.status == "open"
    # A finding with no list of places (any other check) is never a reason to merge.
    assert adopt_places(db, app, SOURCE, old) == 0
