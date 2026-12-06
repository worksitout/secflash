"""A leaked key in files with no git history (an uploaded zip, a GitLab or Bitbucket archive) is
told apart by its key, not by its line: a commit that moves the line leaves the finding what it
was, the same key in two files is one finding with two places, and the row an older scan stored
per file and line is taken over by the key's row with its status, so nothing closes and reopens.
Keys are put together at run time so no key-shaped text sits in this repo.

Uses: worker.jobs.code_upload, app.services (finding_adopt, findings), the db fixture.
Used by: pytest.
"""

from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, Event, Finding
from app.services.finding_adopt import adopt_places
from app.services.findings import record_results
from app.services.projects import default_project
from core.findings import Category, FindingIn, Severity
from core.secret_places import KEY_LOCATION, shown_place
from worker.jobs import code_upload

TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
OTHER = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
RULE = "github-pat"


def _leak(root: Path, file: str, line: int) -> dict[str, Any]:
    return {
        "RuleID": RULE,
        "File": str(root / file),
        "StartLine": line,
        "EndLine": line,
        "Match": "REDACTED",
    }


def _write(root: Path, file: str, lines_before: int, key: str = TOKEN) -> None:
    (root / file).parent.mkdir(parents=True, exist_ok=True)
    (root / file).write_text("// x\n" * lines_before + f'const t = "{key}";\n', encoding="utf-8")


def test_a_key_keeps_its_place_when_its_line_moves(tmp_path: Path) -> None:
    _write(tmp_path, "config.js", 1)
    (before,) = code_upload.secret_findings([_leak(tmp_path, "config.js", 2)], "me/shop", tmp_path)
    _write(tmp_path, "config.js", 6)  # a commit added five lines above it
    (after,) = code_upload.secret_findings([_leak(tmp_path, "config.js", 7)], "me/shop", tmp_path)
    assert KEY_LOCATION.search(before.location) and before.location.startswith("me/shop#key:")
    assert after.location == before.location
    assert after.fingerprint(1) == before.fingerprint(1)
    assert (before.evidence["line"], after.evidence["line"]) == (2, 7)
    assert shown_place(after.location, after.evidence) == "me/shop/config.js"
    assert TOKEN not in after.model_dump_json()
    # Another key is another finding.
    _write(tmp_path, "config.js", 6, OTHER)
    (other,) = code_upload.secret_findings([_leak(tmp_path, "config.js", 7)], "me/shop", tmp_path)
    assert other.location != before.location


def test_one_key_in_two_files_is_one_finding_with_two_places(tmp_path: Path) -> None:
    _write(tmp_path, "src/b.js", 0)
    _write(tmp_path, "src/a.js", 2)
    report = [_leak(tmp_path, "src/b.js", 1), _leak(tmp_path, "src/a.js", 3)]
    (f,) = code_upload.secret_findings(report, "upload", tmp_path)
    assert f.title == f"A {RULE} is in 2 places" and f.severity == Severity.critical
    assert f.evidence["places"] == [
        {"file": "src/a.js", "line": 3},
        {"file": "src/b.js", "line": 1},
    ]
    assert f.evidence["places_count"] == 2 and f.evidence["file"] == "src/a.js"
    # Places out of the scan scope go when another place is in scope.
    (scoped,) = code_upload.secret_findings(
        report, "upload", tmp_path, in_scope=lambda file: file == "src/b.js"
    )
    assert scoped.evidence["places"] == [{"file": "src/b.js", "line": 1}]
    assert scoped.location == f.location


def test_a_key_that_cant_be_read_back_stays_named_by_its_line(tmp_path: Path) -> None:
    report = [_leak(tmp_path, "gone.js", 4)]  # the file isn't there: nothing to read
    (f,) = code_upload.secret_findings(report, "upload", tmp_path)
    assert f.location == "upload/gone.js:4" and "places" not in f.evidence


def test_the_row_stored_per_line_becomes_the_keys_row(db: Session, tmp_path: Path) -> None:
    app = App(project_id=default_project(db).id, name="shop", url="https://x.example")
    app.host = "x.example"
    db.add(app)
    db.flush()
    old = FindingIn(  # what a scan stored before keys were told apart by id
        check_id=f"code.secret.{RULE}",
        category=Category.code,
        severity=Severity.critical,
        title=f"A {RULE} is in config.js",
        location="upload/config.js:2",
        evidence={"rule": RULE, "file": "config.js", "line": 2, "history": False},
    )
    record_results(db, app, "code_scan", [old])
    row = db.scalars(select(Finding).where(Finding.app_id == app.id)).one()
    row.status = "ignored"
    row.ignored_reason = "test key"
    db.flush()
    new_before = len(list(db.scalars(select(Event).where(Event.kind == "new_issue"))))

    _write(tmp_path, "config.js", 1)
    items = code_upload.secret_findings([_leak(tmp_path, "config.js", 2)], "upload", tmp_path)
    assert adopt_places(db, app, "code_scan", items) == 0
    out = record_results(db, app, "code_scan", items)
    rows = list(db.scalars(select(Finding).where(Finding.app_id == app.id)))
    assert [r.id for r in rows] == [row.id] and not out.new
    assert rows[0].location == items[0].location and rows[0].status == "ignored"
    assert rows[0].ignored_reason == "test key"
    assert len(list(db.scalars(select(Event).where(Event.kind == "new_issue")))) == new_before
