"""Tests for the pull request review job on a local git repo, with the scanners faked and GitHub's
API mocked: only what the change added is reported (the new key, the eval on a new line, the hole
in the new package; never the old eval or the old package's hole), the result reaches the pull
request as one summary comment updated in place, line comments never repeated and a commit status,
no secret value reaches GitHub, a token that can't write still leaves the review in SecFlash, a
public repo pauses with an alert, and a review that can't run is saved as failed.

Uses: tests.change_review_fakes, worker.jobs.change_review, worker.main, respx. Used by: pytest.
"""

import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest
import respx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, App, ChangeReview, Event, Job
from app.services import change_reviews
from tests.change_review_fakes import (
    NUMBER,
    REPO,
    TOKEN,
    FakeGitHub,
    fake_tools,
    git,
    make_repo,
    push_again,
    queue_review,
    review_app,
)
from worker.jobs import code_github, code_patterns, code_scan
from worker.jobs.change_review import diff, packages, text
from worker.jobs.change_review.publish import MAX_INLINE
from worker.jobs.code_patterns import tools
from worker.jobs.threats.inventory import Item
from worker.main import reap, run_one

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


@pytest.fixture
def gh() -> Iterator[FakeGitHub]:
    with respx.mock(assert_all_called=False) as router:
        yield FakeGitHub(router)


@pytest.fixture
def origin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, str]:
    repo, head = make_repo(tmp_path)
    monkeypatch.setattr(code_github, "clone_url", lambda name: str(repo))
    return repo, head


def _run(db: Session) -> None:
    while run_one(db):
        pass
    db.expire_all()


def _review(db: Session) -> ChangeReview:
    return db.scalars(select(ChangeReview).order_by(ChangeReview.id.desc())).first()  # type: ignore[return-value]


# --- reading the change ----------------------------------------------------------------------


def test_only_added_and_changed_lines_are_listed(tmp_path: Path) -> None:
    repo, head = make_repo(tmp_path)
    base = git("rev-parse", "main", cwd=repo)
    # A changed line that looks like a diff header, a name with a space, a deleted file.
    git("checkout", "-q", "feature", cwd=repo)
    (repo / "notes.txt").write_text("++ b/app/run.py\n@@ -1 +1 @@\n")
    (repo / "my file.py").write_text("a = 1\n")
    (repo / "package-lock.json").unlink()
    git("add", "-A", cwd=repo)
    git("commit", "-qm", "odd", cwd=repo)
    lines, cut = diff.changed_lines(repo, base, git("rev-parse", "HEAD", cwd=repo))
    assert not cut
    assert lines == {
        "app/run.py": {4, 5},
        "config.py": {1, 2},
        "notes.txt": {1, 2},
        "my file.py": {1},
    }
    assert head != base


def test_a_huge_change_is_cut_off(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, head = make_repo(tmp_path)
    monkeypatch.setattr(diff, "MAX_FILES", 1)
    lines, cut = diff.changed_lines(repo, git("rev-parse", "main", cwd=repo), head)
    assert cut and len(lines) == 1


def test_package_diff() -> None:
    old = [
        Item("npm", "express", "4.19.2"),
        Item("npm", "left-pad", "1.3.0"),
        Item("npm", "ms", "2.0.0"),
        Item("npm", "ms", "2.1.3"),
        Item("PyPI", "Flask_Login", "0.6.0"),
    ]
    new = [
        Item("npm", "express", "5.0.0"),
        Item("npm", "lodash", "4.17.15", exposure="dev"),
        Item("npm", "ms", "2.1.3"),  # one of two versions left: not a change
        Item("PyPI", "flask-login", "0.6.3"),  # the same package under PyPI's naming rule
    ]
    got = packages.diff(old, new)
    assert [(p["name"], p["version"], p["dev"]) for p in got.added] == [("lodash", "4.17.15", True)]
    assert [p["name"] for p in got.removed] == ["left-pad"]
    assert [(p["name"], p["was"], p["version"], p["major"]) for p in got.changed] == [
        ("flask-login", "0.6.0", "0.6.3", False),
        ("express", "4.19.2", "5.0.0", True),
    ]
    assert got.new_keys == {
        ("npm", "express", "5.0.0"),
        ("npm", "lodash", "4.17.15"),
        ("PyPI", "flask-login", "0.6.3"),
    }
    assert got.stored()["totals"] == {"added": 1, "removed": 1, "changed": 2, "major": 1}
    assert packages.major("v2.1") == 2 and packages.major("latest") is None


def test_the_pattern_scan_reads_only_the_listed_files_and_lines(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, _ = make_repo(tmp_path)
    git("checkout", "-q", "feature", cwd=repo)
    fake_tools(monkeypatch)
    only = {"app/run.py": {5}, "config.py": {2}, "../outside.py": {1}, ".git/hooks/x.py": {1}}
    got = tools.collect(repo, [], [], only)
    assert got.files["python"] == ["app/run.py", "config.py"]
    assert tools.collect(repo, [], ["app"], only).files["python"] == ["config.py"]
    scan = code_patterns.scan(repo, REPO, "a" * 40, [], [], tmp_path, only=only)
    (found,) = scan.findings
    assert found.evidence["lines"] == [5]  # the eval on line 2 was there before
    # Without the list every file and line counts, as in the code scan.
    (whole,) = code_patterns.scan(repo, REPO, "a" * 40, [], [], tmp_path).findings
    assert whole.evidence["lines"] == [2, 5]


# --- the job ---------------------------------------------------------------------------------


def test_review_reports_only_what_the_change_added(
    db: Session, gh: FakeGitHub, origin: tuple[Path, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _, head = origin
    calls = fake_tools(monkeypatch)
    app = review_app(db)
    queue_review(db, app, head)
    _run(db)
    review = _review(db)
    assert review.status == "done" and review.verdict == "fail" and review.error == ""
    items = {i["check_id"]: i for i in review.result["items"]}  # type: ignore[index]
    assert set(items) == {"code.secret.github-pat", "code.pattern.exec", "code.dependency"}
    key = items["code.secret.github-pat"]
    assert key["severity"] == "critical" and (key["file"], key["line"]) == ("config.py", 2)
    assert key["in_diff"] and key["leak"]
    risky = items["code.pattern.exec"]
    assert (risky["file"], risky["line"], risky["in_diff"]) == ("app/run.py", 5, True)
    hole = items["code.dependency"]
    assert "lodash 4.17.15" in hole["title"] and not hole["in_diff"]
    assert "jest" not in str(review.result)  # its hole was there before the change
    totals = review.result["packages"]["totals"]  # type: ignore[index]
    assert totals == {"added": 1, "removed": 1, "changed": 1, "major": 1}
    assert review.result["unchecked"] == []  # type: ignore[index]
    # gitleaks read only the new commits, and bandit only the changed Python files.
    assert ["bandit", "app/run.py", "config.py"] in calls
    # The clone is gone (Windows keeps git's read-only object files; the code is deleted).
    left = Path(code_scan.scratch()).rglob("*")
    assert not [p for p in left if p.is_file() and ".git" not in p.parts]

    # On GitHub: pending first, then one summary comment, the line comments and the verdict.
    assert [s["state"] for s in gh.statuses] == ["pending", "failure"]
    assert all(s["sha"] == head and s["context"] == "SecFlash" for s in gh.statuses)
    assert (
        "Failed: this change adds 2 critical and 1 medium issues." in gh.statuses[1]["description"]
    )
    (comment,) = gh.comments.values()
    assert comment.startswith(text.MARK) and "SecFlash review failed" in comment
    assert "1 added, 1 removed, 1 changed version, 1 of them a major jump" in comment
    assert f"https://github.com/{REPO}/blob/{head}/config.py#L2" in comment
    (sent,) = gh.reviews
    assert sent["commit_id"] == head and sent["event"] == "COMMENT"
    assert {(c["path"], c["line"], c["side"]) for c in sent["comments"]} == {
        ("config.py", 2, "RIGHT"),
        ("app/run.py", 5, "RIGHT"),
    }
    assert TOKEN not in gh.sent() and TOKEN not in str(review.result)
    assert "The value itself stays in SecFlash." in gh.sent()
    assert review.comment_id == 501 and review.posted["error"] == ""  # type: ignore[index]
    db.refresh(app)
    assert app.pr_review_last["verdict"] == "fail" and app.pr_review_last["error"] == ""  # type: ignore[index]
    assert db.scalar(select(Job.status)) == "done"

    (row,) = change_reviews.rows(db)
    assert (row["number"], row["status"], row["verdict"], row["severity"]) == (
        NUMBER,
        "done",
        "fail",
        "critical",
    )
    assert row["commit"] == head[:7] and row["not_posted"] == ""


def test_a_second_push_updates_the_comment_and_repeats_no_line_comment(
    db: Session, gh: FakeGitHub, origin: tuple[Path, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, head = origin
    fake_tools(monkeypatch)
    app = review_app(db, pr_review_fail_on="medium")
    queue_review(db, app, head)
    _run(db)
    newer = push_again(repo)
    queue_review(db, app, newer)
    _run(db)
    assert gh.comment_posts == 1 and len(gh.comments) == 1  # edited, never a second comment
    assert f"Commit `{newer[:7]}`" in gh.comments[501]
    # The exec finding is one place per file, already commented on at line 5: nothing new.
    assert len(gh.reviews) == 1
    assert _review(db).comment_id == 501
    assert len(change_reviews.rows(db)) == 1  # one row per pull request: its newest review
    assert change_reviews.rows(db)[0]["commit"] == newer[:7]


def test_the_floor_decides_pass_or_fail(
    db: Session, gh: FakeGitHub, origin: tuple[Path, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _, head = origin
    fake_tools(monkeypatch)
    # Out of scope: the key and the lockfile. Only the medium eval is left.
    app = review_app(db, repo_exclude="config.py\npackage-lock.json")
    queue_review(db, app, head)
    _run(db)
    review = _review(db)
    assert [i["check_id"] for i in review.result["items"]] == ["code.pattern.exec"]  # type: ignore[index]
    assert review.verdict == "pass" and gh.statuses[-1]["state"] == "success"
    assert "SecFlash review passed" in gh.comments[501]
    app.pr_review_fail_on = "medium"
    queue_review(db, app, head, number=NUMBER, head_sha="b" * 40)  # stale: the head moved
    _run(db)
    assert _review(db).status == "superseded"
    assert len(change_reviews.rows(db)) == 1


def test_a_pull_request_cant_hide_itself_with_an_ignore_file(
    db: Session, gh: FakeGitHub, origin: tuple[Path, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, _ = origin
    git("checkout", "-q", "feature", cwd=repo)
    (repo / ".secflashignore").write_text("config.py\napp\n")
    git("add", "-A", cwd=repo)
    git("commit", "-qm", "hide", cwd=repo)
    head = git("rev-parse", "HEAD", cwd=repo)
    git("update-ref", f"refs/pull/{NUMBER}/head", head, cwd=repo)
    git("checkout", "-q", "main", cwd=repo)
    fake_tools(monkeypatch)
    queue_review(db, review_app(db), head)
    _run(db)
    found = {i["check_id"] for i in _review(db).result["items"]}  # type: ignore[index]
    assert {"code.secret.github-pat", "code.pattern.exec"} <= found


def test_a_token_that_cant_write_still_leaves_the_review_in_secflash(
    db: Session, gh: FakeGitHub, origin: tuple[Path, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _, head = origin
    fake_tools(monkeypatch)
    gh.deny = {"statuses", "comments", "reviews"}
    app = review_app(db)
    queue_review(db, app, head)
    _run(db)
    review = _review(db)
    assert review.status == "done" and review.verdict == "fail" and review.comment_id is None
    why = review.posted["error"]  # type: ignore[index]
    assert "can't write to pull requests" in why
    assert "Pull requests and Commit statuses" in why
    assert gh.statuses == [] and gh.comments == {} and gh.reviews == []
    db.refresh(app)
    assert app.pr_review_last["error"] == why  # type: ignore[index]
    assert change_reviews.rows(db)[0]["not_posted"] == why


def test_one_missing_permission_still_writes_the_rest(
    db: Session, gh: FakeGitHub, origin: tuple[Path, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _, head = origin
    fake_tools(monkeypatch)
    gh.deny = {"statuses"}
    queue_review(db, review_app(db), head)
    _run(db)
    review = _review(db)
    assert len(gh.comments) == 1 and len(gh.reviews) == 1 and gh.statuses == []
    assert "It needs Commit statuses set to Read and write" in review.posted["error"]  # type: ignore[index]
    assert len(review.posted["inline"]) == 2  # type: ignore[index]


def test_a_repo_turned_public_pauses_with_an_alert(
    db: Session, gh: FakeGitHub, origin: tuple[Path, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _, head = origin
    calls = fake_tools(monkeypatch)
    gh.private = False
    app = review_app(db)
    queue_review(db, app, head)
    _run(db)
    db.refresh(app)
    assert "is public" in app.pr_review_paused
    assert _review(db) is None and calls == []  # nothing reviewed, nothing kept
    assert gh.statuses == [] and gh.comments == {} and gh.reviews == []
    (alert,) = db.scalars(select(Alert))
    assert alert.kind == "github_sync_paused" and "Pull request reviews paused" in alert.title
    # A second pull request while paused: no second alert. Private again: it resumes.
    queue_review(db, app, head)
    _run(db)
    assert len(list(db.scalars(select(Alert)))) == 1
    gh.private = True
    queue_review(db, app, head)
    _run(db)
    db.refresh(app)
    assert app.pr_review_paused == "" and _review(db).status == "done"
    kinds = [e.kind for e in db.scalars(select(Event).order_by(Event.id))]
    assert kinds.count("pr_review_paused") == 1 and "pr_review_resumed" in kinds


def test_a_review_that_cant_run_shows_as_failed(
    db: Session, gh: FakeGitHub, origin: tuple[Path, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _, head = origin
    app = review_app(db)
    # No scanner is installed: nothing was checked, so it must not read as a pass.
    fake_tools(monkeypatch, installed=False)
    queue_review(db, app, head)
    _run(db)
    review = _review(db)
    assert review.status == "failed" and review.verdict == "" and "scanners" in review.error
    assert [s["state"] for s in gh.statuses] == ["pending", "error"]
    assert gh.comments == {} and gh.reviews == []
    (row,) = change_reviews.rows(db)
    assert row["status"] == "failed" and row["error"] == review.error
    assert db.scalar(select(Job.status)) == "done"  # never retried
    # A branch that is gone: a plain reason. A clone that breaks: no git output in the row.
    queue_review(db, app, "c" * 40, base_ref="gone")
    _run(db)
    assert "has no branch gone" in _review(db).error
    monkeypatch.setattr(
        code_github, "clone_url", lambda name: str(Path(code_scan.scratch()) / "no")
    )
    queue_review(db, app, "d" * 40)
    _run(db)
    assert _review(db).error == "The review stopped on an error. Logs has the detail."
    db.refresh(app)
    assert app.pr_review_last["error"] == _review(db).error  # type: ignore[index]


def test_a_review_turned_off_or_whose_worker_died(
    db: Session, gh: FakeGitHub, origin: tuple[Path, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _, head = origin
    fake_tools(monkeypatch)
    app = review_app(db)
    review = queue_review(db, app, head)
    # The worker died mid-review: the queue gives the job up and the row says so.
    job = db.scalars(select(Job)).one()
    job.status, job.attempts, job.locked_by = "running", 1, "dead-worker"
    review.status = "running"
    db.commit()
    reap(db, mine="dead-worker")
    db.expire_all()
    assert _review(db).status == "failed" and "worker stopped" in _review(db).error
    # Turned off after a review was queued: it is dropped, and nothing is written.
    queue_review(db, app, "e" * 40)
    db.get(App, app.id).pr_review = False  # type: ignore[union-attr]
    db.commit()
    _run(db)
    assert [r.head_sha for r in db.scalars(select(ChangeReview))] == [head]
    assert gh.statuses == []


# --- the words -------------------------------------------------------------------------------


def _item(**over: object) -> dict:
    base = {
        "check_id": "code.pattern.exec",
        "code": "SF-SEC-705",
        "severity": "medium",
        "title": "eval or exec in app/run.py:5",
        "summary": "eval() runs a string as Python.",
        "fix": "Don't run text as code.",
        "file": "app/run.py",
        "line": 5,
        "link": "",
        "in_diff": True,
        "leak": False,
        "dev_only": False,
        "on_live_site": False,
        "known_exploited": False,
        "epss_percent": None,
    }
    return {**base, **over}


def test_summary_text_is_safe_and_capped() -> None:
    nasty = _item(
        title="Risky [x](http://evil.example) @octocat <img src=x> in a|b.py",
        file="docs/a very long path/that/keeps/going/and/going/file name.py",
        fix="Ask @someone",
    )
    hole = _item(
        check_id="code.exploited",
        severity="critical",
        title="lodash 4.17.15: attackers are using CVE-2021-23337",
        file="package-lock.json",
        line=None,
        in_diff=False,
        known_exploited=True,
        dev_only=True,
        epss_percent=12.5,
    )
    items = [hole, nasty, *[_item(line=n) for n in range(40)]]
    result = {"items": items, "more_items": 3, "packages": None, "unchecked": ["Secrets"]}
    body = text.summary(REPO, "a" * 40, result, "fail", "critical", "https://secflash.example")
    assert "@octocat" not in body and "@someone" not in body  # no one is mentioned
    assert "[x](http" not in body and r"\<img" in body and "a|b.py" not in body
    assert "docs/a%20very%20long%20path/that/keeps/going/and/going/file%20name.py#L5" in body
    assert "(attackers are using it (CISA KEV), EPSS 12.5%, dev only)" in body
    assert body.count("\n- **") == text.MAX_LISTED and "15 more are listed in SecFlash." in body
    assert "Not checked: Secrets." in body
    assert "[Open in SecFlash](https://secflash.example/monitoring/repo-updates)" in body
    status = text.status_line(result, "fail")
    assert status.startswith("Failed: this change adds 45 issues.") and len(status) <= 140
    assert text.status_line({"items": [], "unchecked": []}, "pass") == (
        "Passed: this change adds no issues."
    )
    leak = text.line_comment(_item(leak=True, summary="It is still in this file."))
    assert "The value itself stays in SecFlash." in leak and "still in this file" not in leak
    assert MAX_INLINE == 10
