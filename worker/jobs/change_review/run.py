"""The pull request review job (kind change_review, queued by app.services.change_reviews from
GitHub's webhook). Checks the repo is still private (a public one pauses reviews with an alert, as
the issues sync does), clones the base branch, fetches the pull request's head, finds what the
change added (steps), saves it on the review's row with pass or fail against the app's floor, then
writes it to the pull request (publish). A review that can't run is saved as failed with a plain
reason, so it shows on Monitoring → Repo updates; the job itself never fails or retries. What the
token couldn't write is kept on the app. Heavy job.

Uses: app.models, app.services (alerts, alert_texts, change_reviews, events, github,
github_issues),
worker.jobs.code_scan (scratch), worker.jobs.code_github (clone, MAX_REPO_KB), .diff, .steps,
.publish, .text. Used by: worker.main.
"""

import logging
import shutil
import tempfile
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, ChangeReview, Job
from app.services import change_reviews
from app.services.alert_texts import render
from app.services.alerts import create_alert, enabled_kinds
from app.services.events import log_event
from app.services.github import GitHubError, check_repo, token
from app.services.github_issues import SEVERITIES
from worker.jobs import code_github, code_scan
from worker.jobs.base import JobSkipped
from worker.jobs.change_review import diff, publish, steps, text
from worker.jobs.github_issues import PAUSED_KIND

log = logging.getLogger("secflash.change_review")
STOPPED = "The review stopped on an error. Logs has the detail."
NOTHING_RAN = "None of the scanners could run, so this change wasn't reviewed."


class _Paused(Exception):
    """The repo is public: nothing is reviewed or written."""


class _Superseded(Exception):
    """The pull request moved on to a newer commit, which gets its own review."""


def _pause(db: Session, app: App, repo: str) -> None:
    """The repo turned public: stop reviewing (once: one alert and one log line)."""
    if app.pr_review_paused:
        return
    app.pr_review_paused = change_reviews.public_repo_text(repo)
    log_event(
        db,
        "pr_review_paused",
        f"Pull request reviews paused for {app.name}: {repo} is public now",
        app_id=app.id,
    )
    if PAUSED_KIND in enabled_kinds(db):
        title, message = render(db, PAUSED_KIND, "reviews", app=app.name, repo=repo)
        create_alert(db, PAUSED_KIND, title, message, app=app, severity="medium")


def _resume(db: Session, app: App) -> None:
    if app.pr_review_paused:
        app.pr_review_paused = ""
        log_event(
            db,
            "pr_review_resumed",
            f"Pull request reviews resumed for {app.name}: {app.repo} is private again",
            app_id=app.id,
        )


def _find(db: Session, app: App, review: ChangeReview, tok: str) -> dict[str, Any]:
    """Clone, read the change and run the steps. The clone is deleted before this returns."""
    work = Path(tempfile.mkdtemp(prefix="secflash-review-", dir=code_scan.scratch()))
    try:
        repo_dir, base_dir = work / "repo", work / "base"
        code_github.clone(review.repo, review.base_ref, repo_dir, tok)
        if diff.fetch_head(repo_dir, review.number, tok) != review.head_sha:
            raise _Superseded
        change = diff.read(repo_dir, review.head_sha, base_dir)
        found = steps.find(db, app, repo_dir, base_dir, change, work)
        return steps.stored(found, change)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _review(db: Session, app: App, review: ChangeReview, tok: str) -> dict[str, Any]:
    info = check_repo(tok, review.repo)
    if not info["private"]:
        _pause(db, app, info["full_name"])
        raise _Paused
    _resume(db, app)
    if info["size_kb"] > code_github.MAX_REPO_KB:
        raise JobSkipped(f"The repo is over {code_github.MAX_REPO_KB // 1000} MB; reviews skip it.")
    publish.announce(tok, review.repo, review.head_sha, "pending", text.PENDING)
    result = _find(db, app, review, tok)
    if set(steps.PARTS) <= set(result["unchecked"]):
        raise JobSkipped(NOTHING_RAN)
    return result


def _already(db: Session, review: ChangeReview) -> tuple[int | None, set[str]]:
    """(the summary comment, the places commented on) by earlier reviews of this pull request."""
    earlier = db.scalars(
        select(ChangeReview)
        .where(
            ChangeReview.app_id == review.app_id,
            ChangeReview.repo == review.repo,
            ChangeReview.number == review.number,
            ChangeReview.id != review.id,
        )
        .order_by(ChangeReview.id.desc())
    )
    comment: int | None = None
    places: set[str] = set()
    for row in earlier:
        comment = comment or row.comment_id
        places.update((row.posted or {}).get("inline") or [])
    return comment, places


def _fail(db: Session, app: App, review: ChangeReview, why: str, tok: str | None) -> None:
    review.status, review.error, review.finished_at = "failed", why, utcnow()
    app.pr_review_last = {
        "at": utcnow().isoformat(),
        "number": review.number,
        "verdict": "",
        "error": why,
    }
    log_event(
        db,
        "pr_review_failed",
        f"Review of {review.repo} #{review.number} for {app.name} couldn't run: {why}",
        app_id=app.id,
    )
    db.commit()
    if tok:
        publish.announce(tok, review.repo, review.head_sha, "error", text.COULD_NOT_RUN)


def _finish(db: Session, app: App, review: ChangeReview, result: dict[str, Any], tok: str) -> None:
    floor = app.pr_review_fail_on
    failing = SEVERITIES.get(floor, ("critical",))
    review.result = result
    review.verdict = "fail" if any(i["severity"] in failing for i in result["items"]) else "pass"
    review.status, review.finished_at = "done", utcnow()
    db.commit()  # the review is kept whatever GitHub answers next
    comment, places = _already(db, review)
    posted = publish.publish(
        tok, review.repo, review.number, review.head_sha, result, review.verdict, floor,
        comment, places,
    )  # fmt: skip
    review.comment_id = posted.pop("comment_id")
    review.posted = posted
    app.pr_review_last = {
        "at": utcnow().isoformat(),
        "number": review.number,
        "verdict": review.verdict,
        "error": posted["error"],
    }
    log_event(
        db,
        "pr_review_done",
        f"Review of {review.repo} #{review.number} for {app.name} "
        f"{'failed' if review.verdict == 'fail' else 'passed'}: "
        f"this change adds {text.counts(result['items'])}",
        app_id=app.id,
    )
    db.commit()


def run_change_review(db: Session, job: Job) -> None:
    review = db.get(ChangeReview, int(job.payload.get("review_id") or 0), with_for_update=True)
    if review is None or review.status != "queued":
        db.commit()
        return
    app = db.get(App, review.app_id)
    if app is None or not app.pr_review or app.repo != review.repo:
        db.delete(review)  # turned off or unlinked since it was queued
        db.commit()
        return
    review.status = "running"
    db.commit()
    tok: str | None = None
    try:
        tok = token(db)
        result = _review(db, app, review, tok)
    except _Paused:
        db.delete(review)
        db.commit()
    except _Superseded:
        review.status, review.finished_at = "superseded", utcnow()
        db.commit()
    except (GitHubError, JobSkipped) as exc:
        _fail(db, app, review, str(exc), tok)
    except Exception as exc:  # whatever it was, the row must say the review didn't run
        db.rollback()
        log.warning(
            "review %s (app %s) stopped: %s: %s", review.id, app.id, type(exc).__name__, exc
        )
        _fail(db, app, review, STOPPED, tok)
    else:
        _finish(db, app, review, result, tok)
