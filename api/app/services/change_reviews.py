"""Pull request reviews, the per-app opt-in (App settings, admins only, private repos only, like
GitHub issues): turning it on, queueing one review per head commit when GitHub's signed webhook
reports a pull request (at most PER_HOUR an hour per app; a newer push replaces a review still
waiting, so nothing piles up), marking a review whose worker died, and the rows Monitoring → Repo
updates shows. The worker does the work and every GitHub call (worker.jobs.change_review).

Uses: app.models, app.services (app_gate, events, github, github_issues), worker.queue.
Used by: app.routes (hooks, monitoring), app.services.app_update, worker.jobs.change_review,
worker.main, worker.housekeeping.
"""

import re
from datetime import timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, ChangeReview, Job, Project
from app.services import app_gate
from app.services.events import log_event
from app.services.github import GitHubError, check_repo, token
from app.services.github_issues import SEVERITIES
from app.services.repo_hosts import github_repo
from worker.queue import enqueue

KIND = "change_review"
ACTIONS = ("opened", "synchronize", "reopened")
PER_HOUR = 12
DAYS = 30
MAX_ROWS = 200
LIVE = ("queued", "running")
SHORT_COMMIT = 7
WORKER_DIED = "The worker stopped while reviewing this change (out of memory?)."
_SHA = re.compile(r"[0-9a-f]{40,64}")
_SEVERITY_ORDER = ("critical", "medium", "info")


def public_repo_text(repo: str) -> str:
    return (
        f"{repo} is public. A review comment on a public repo is public too, so it would show "
        "this app's weak spots to anyone. Make the repo private to turn this on."
    )


def check_can_turn_on(db: Session, repo: str | None) -> None:
    """Refuse (GitHubError, a plain sentence) unless the app's repo is linked, readable and
    private."""
    if not repo:
        raise GitHubError("Link a GitHub repo first (App settings → GitHub repo).")
    found = check_repo(token(db), repo)
    if not found["private"]:
        raise GitHubError(public_repo_text(found["full_name"]))


def apply_settings(db: Session, app: App, enabled: bool | None, fail_on: str | None) -> bool:
    """Change the switch and/or the fail floor. Turning it on checks the repo. Returns whether
    anything changed; a change is logged."""
    if fail_on is not None and fail_on not in SEVERITIES:
        raise GitHubError("The check fails at critical or medium.")
    before = (app.pr_review, app.pr_review_fail_on)
    if enabled and not app.pr_review:
        check_can_turn_on(db, github_repo(app))
        app.pr_review_paused = ""
    if enabled is not None:
        app.pr_review = enabled
    if fail_on is not None:
        app.pr_review_fail_on = fail_on
    if (app.pr_review, app.pr_review_fail_on) == before:
        return False
    floor = "critical" if app.pr_review_fail_on == "critical" else "medium and up"
    what = f"on (fails at {floor})" if app.pr_review else "off"
    log_event(
        db,
        "settings_changed",
        f"{app.name}: pull request reviews turned {what}",
        app_id=app.id,
        actor="user",
        data={"pr_review": app.pr_review, "fail_on": app.pr_review_fail_on},
    )
    return True


def stop_on_unlink(app: App) -> None:
    """The repo was unlinked or changed: reviews stop (turn them on again for a new repo)."""
    app.pr_review = False
    app.pr_review_paused = ""
    app.pr_review_last = None


def _start(db: Session, app: App, number: int, head: str, title: str, base_ref: str) -> bool:
    """Queue this head commit's review, once. False when it was reviewed or queued already, or
    the app had its PER_HOUR."""
    same = list(
        db.scalars(
            select(ChangeReview)
            .where(
                ChangeReview.app_id == app.id,
                ChangeReview.repo == app.repo,
                ChangeReview.number == number,
            )
            .with_for_update()
        )
    )
    if any(r.head_sha == head for r in same):
        return False
    waiting = next((r for r in same if r.status == "queued"), None)
    if waiting is not None:
        # Its job hasn't started: it reviews the newest commit instead, and no second job waits.
        waiting.head_sha, waiting.title, waiting.base_ref = head, title, base_ref
        return True
    recent = db.scalar(
        select(func.count(ChangeReview.id)).where(
            ChangeReview.app_id == app.id,
            ChangeReview.created_at > utcnow() - timedelta(hours=1),
        )
    )
    if (recent or 0) >= PER_HOUR:
        return False
    review = ChangeReview(
        app_id=app.id, repo=app.repo, number=number, head_sha=head, title=title, base_ref=base_ref
    )
    db.add(review)
    db.flush()
    # Heavy, like the code scan: it runs the same tools, one heavy job at a time.
    enqueue(db, KIND, {"app_id": app.id, "review_id": review.id}, heavy=True, max_attempts=1)
    return True


def queue_for_pull_request(db: Session, payload: dict[str, Any]) -> int:
    """From GitHub's pull_request webhook: start a review for each app with reviews on whose repo
    and branch the pull request goes into. Returns how many started."""
    if payload.get("action") not in ACTIONS:
        return 0
    pr, repo = payload.get("pull_request"), payload.get("repository")
    if not isinstance(pr, dict) or not isinstance(repo, dict):
        return 0
    head, base = pr.get("head"), pr.get("base")
    sha = str(head.get("sha") or "") if isinstance(head, dict) else ""
    base_ref = str(base.get("ref") or "") if isinstance(base, dict) else ""
    number = pr.get("number")
    if type(number) is not int or number < 1 or not _SHA.fullmatch(sha) or not base_ref:
        return 0
    apps = db.scalars(
        select(App).where(
            App.status == "active",
            App.parent_id.is_(None),  # a preview's code is its parent's
            App.pr_review.is_(True),
            App.repo_host == "github",
            func.lower(App.repo) == str(repo.get("full_name") or "").lower(),
        )
    )
    started = 0
    for app in apps:
        if base_ref != (app.repo_branch or repo.get("default_branch")):
            continue
        if not app_gate.is_open(db, app):
            continue
        started += _start(db, app, number, sha, str(pr.get("title") or "")[:255], base_ref[:255])
    return started


def job_died(db: Session, job: Job) -> None:
    """A review job the queue gave up on (its worker died): say so on the review's row."""
    review = db.get(ChangeReview, int(job.payload.get("review_id") or 0))
    if review is not None and review.status in LIVE:
        review.status, review.error, review.finished_at = "failed", WORKER_DIED, utcnow()


def worst(items: list[dict[str, Any]]) -> str:
    found = {str(i.get("severity")) for i in items}
    return next((s for s in _SEVERITY_ORDER if s in found), "info")


def _row(review: ChangeReview, app: App, project: str) -> dict[str, Any]:
    result = review.result or {}
    items = list(result.get("items") or [])
    packages = result.get("packages") or {}
    return {
        "id": review.id,
        "app_id": app.id,
        "app_name": app.name,
        "project": project,
        "repo": review.repo,
        "number": review.number,
        "title": review.title,
        "commit": review.head_sha[:SHORT_COMMIT],
        "url": f"https://github.com/{review.repo}/pull/{review.number}",
        "at": review.finished_at or review.created_at,
        "status": review.status,
        "verdict": review.verdict,
        "error": review.error,
        "severity": worst(items),
        "items": items,
        "more_items": int(result.get("more_items") or 0),
        "added": list(packages.get("added") or []),
        "removed": list(packages.get("removed") or []),
        "changed": list(packages.get("changed") or []),
        "unchecked": list(result.get("unchecked") or []),
        "not_posted": str((review.posted or {}).get("error") or ""),
    }


def rows(
    db: Session, project_id: int | None = None, app_id: int | None = None
) -> list[dict[str, Any]]:
    """The newest review of each pull request from the last DAYS days, newest first. A failed
    one shows too: a review that couldn't run must not read as a clean one. `project_id` and
    `app_id` keep it to one project's apps or one app."""
    scope = []
    if project_id is not None:
        scope.append(App.project_id == project_id)
    if app_id is not None:
        scope.append(App.id == app_id)
    found = db.execute(
        select(ChangeReview, App)
        .join(App, ChangeReview.app_id == App.id)
        .where(
            ChangeReview.created_at >= utcnow() - timedelta(days=DAYS),
            ChangeReview.status != "superseded",
            App.parent_id.is_(None),
            *scope,
        )
        .order_by(ChangeReview.created_at.desc(), ChangeReview.id.desc())
    ).all()
    projects = {p.id: p.name for p in db.scalars(select(Project))}
    out: list[dict[str, Any]] = []
    seen: set[tuple[int, str, int]] = set()
    for review, app in found:
        key = (app.id, review.repo, review.number)
        if key in seen:
            continue
        seen.add(key)
        out.append(_row(review, app, projects.get(app.project_id, "")))
        if len(out) == MAX_ROWS:
            break
    return out
