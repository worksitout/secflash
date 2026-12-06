"""Tests for the API side of pull request reviews: the signed GitHub webhook queues one review per
head commit (only for apps with reviews on, only for pull requests into the app's branch, at most
PER_HOUR an hour, and a waiting review moves to the newest commit instead of piling up), the
setting is an admin's and turns on only for a private repo, unlinking the repo turns it off, and
GET /api/monitoring/reviews gives the rows Repo updates shows.

Uses: app.routes (hooks, apps, monitoring), app.services.change_reviews, respx. Used by: pytest.
"""

import hashlib
import hmac
import json
from datetime import timedelta
from typing import Any

import httpx
import respx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import ChangeReview, Job, Scan
from app.services import change_reviews, retention
from app.services.github import API
from app.services.settings import set_setting
from tests.change_review_fakes import NUMBER, REPO, review_app
from tests.helpers import client, invite_user, setup_admin
from worker import maintenance

SECRET = "webhook-secret"
HEAD = "a" * 40


def _event(action: str = "opened", head: str = HEAD, **over: Any) -> dict[str, Any]:
    pr = {
        "number": NUMBER,
        "title": "Add checkout",
        "head": {"sha": head, "ref": "feature"},
        "base": {"sha": "f" * 40, "ref": "main"},
    }
    return {
        "action": action,
        "pull_request": {**pr, **over},
        "repository": {"full_name": REPO, "default_branch": "main"},
    }


def _send(body: Any, secret: str = SECRET, event: str = "pull_request") -> int:
    raw = json.dumps(body).encode()
    digest = hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
    c = client()
    c.headers.pop("X-SecFlash", None)
    headers = {"X-GitHub-Event": event, "X-Hub-Signature-256": f"sha256={digest}"}
    return c.post("/api/hooks/github", content=raw, headers=headers).status_code


def _reviews(db: Session) -> list[ChangeReview]:
    db.expire_all()
    return list(db.scalars(select(ChangeReview).order_by(ChangeReview.id)))


def _jobs(db: Session) -> list[Job]:
    return list(db.scalars(select(Job).where(Job.kind == change_reviews.KIND)))


def test_a_pull_request_queues_one_review_per_head_commit(db: Session) -> None:
    set_setting(db, "github_webhook_secret", SECRET)
    review_app(db)
    assert _send(_event()) == 202
    (review,) = _reviews(db)
    assert (review.repo, review.number, review.head_sha, review.base_ref, review.status) == (
        REPO,
        NUMBER,
        HEAD,
        "main",
        "queued",
    )
    (job,) = _jobs(db)
    assert job.heavy and job.max_attempts == 1 and job.payload["review_id"] == review.id
    # The same commit again (reopened, or GitHub sending twice): nothing more.
    assert _send(_event("reopened")) == 202
    assert _send(_event("synchronize")) == 202
    assert len(_reviews(db)) == 1 and len(_jobs(db)) == 1
    assert list(db.scalars(select(Scan))) == []  # a pull request never starts a scan


def test_a_bad_signature_or_body_starts_nothing(db: Session) -> None:
    set_setting(db, "github_webhook_secret", SECRET)
    review_app(db)
    assert _send(_event(), secret="wrong") == 401
    assert _send(["not", "an", "object"]) == 400
    for bad in (
        _event("closed"),
        _event("labeled"),
        _event(head="not-a-sha"),
        _event(number="7"),
        _event(number=True),
        _event(base={"ref": ""}),
        {"action": "opened", "pull_request": "x", "repository": {"full_name": REPO}},
    ):
        assert _send(bad) == 202
    assert _reviews(db) == []


def test_only_apps_with_reviews_on_and_only_their_branch(db: Session) -> None:
    set_setting(db, "github_webhook_secret", SECRET)
    off = review_app(db, pr_review=False)
    assert _send(_event()) == 202
    assert _reviews(db) == []  # off by default
    off.pr_review = True
    off.status = "paused"
    db.commit()
    assert _send(_event()) == 202
    assert _reviews(db) == []
    off.status = "active"
    off.repo_branch = "release"
    db.commit()
    assert _send(_event()) == 202  # into main, but this app scans release
    other = {**_event(), "repository": {"full_name": "me/other", "default_branch": "main"}}
    assert _send(other) == 202
    assert _reviews(db) == []
    assert _send(_event(base={"ref": "release"})) == 202
    assert len(_reviews(db)) == 1


def test_a_newer_push_replaces_a_waiting_review(db: Session) -> None:
    set_setting(db, "github_webhook_secret", SECRET)
    review_app(db)
    _send(_event())
    _send(_event("synchronize", head="b" * 40))
    (review,) = _reviews(db)
    assert review.head_sha == "b" * 40 and len(_jobs(db)) == 1
    # Once it runs, the next push gets its own review.
    review.status = "running"
    db.commit()
    _send(_event("synchronize", head="c" * 40))
    assert [r.head_sha for r in _reviews(db)] == ["b" * 40, "c" * 40]
    assert len(_jobs(db)) == 2


def test_reviews_are_rate_limited_per_app(db: Session) -> None:
    set_setting(db, "github_webhook_secret", SECRET)
    review_app(db)
    for n in range(1, change_reviews.PER_HOUR + 3):
        assert _send(_event(number=n)) == 202
    assert len(_reviews(db)) == change_reviews.PER_HOUR
    # An hour later there is room again.
    for review in _reviews(db):
        review.created_at = utcnow() - timedelta(hours=2)
    db.commit()
    assert _send(_event(number=99)) == 202
    assert _reviews(db)[-1].number == 99


@respx.mock
def test_the_setting_is_an_admins_and_needs_a_private_repo(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    admin.put("/api/settings", json={"github_token": "github_pat_TEST"})
    repo = respx.get(f"{API}/repos/{REPO}").mock(
        return_value=httpx.Response(
            200, json={"full_name": REPO, "default_branch": "main", "private": False}
        )
    )
    app_id = admin.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    url = f"/api/apps/{app_id}"
    assert admin.get(url).json()["pr_review"] is False  # off by default
    r = admin.patch(url, json={"pr_review": True})
    assert r.status_code == 422 and "Link a GitHub repo first" in r.json()["detail"]
    assert admin.patch(url, json={"repo": REPO}).status_code == 200
    for body in ({"pr_review": True}, {"pr_review_fail_on": "medium"}):
        r = member.patch(url, json=body)
        assert r.status_code == 403 and "admins only" in r.json()["detail"]
    r = admin.patch(url, json={"pr_review": True})
    assert r.status_code == 422 and "is public" in r.json()["detail"]
    repo.mock(
        return_value=httpx.Response(
            200, json={"full_name": REPO, "default_branch": "main", "private": True}
        )
    )
    got = admin.patch(url, json={"pr_review": True, "pr_review_fail_on": "medium"}).json()
    assert (got["pr_review"], got["pr_review_fail_on"], got["pr_review_paused"]) == (
        True,
        "medium",
        "",
    )
    assert admin.patch(url, json={"pr_review_fail_on": "info"}).status_code == 422
    # Unlinking the repo, or linking another one, turns it off.
    respx.get(f"{API}/repos/me/other").mock(
        return_value=httpx.Response(
            200, json={"full_name": "me/other", "default_branch": "main", "private": True}
        )
    )
    assert admin.patch(url, json={"repo": "me/other"}).json()["pr_review"] is False


def test_reviews_endpoint_and_retention(db: Session) -> None:
    c = client()
    assert c.get("/api/monitoring/reviews").status_code == 401
    setup_admin(c)
    member, _ = invite_user(c)
    app = review_app(db)
    item = {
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
    package = {"ecosystem": "npm", "name": "express", "version": "5.0.0", "dev": False}
    db.add_all(
        [
            ChangeReview(
                app_id=app.id,
                repo=REPO,
                number=NUMBER,
                title="Add checkout",
                head_sha=HEAD,
                base_ref="main",
                status="done",
                verdict="pass",
                result={
                    "items": [item],
                    "more_items": 0,
                    "packages": {
                        "added": [],
                        "removed": [],
                        "changed": [{**package, "was": "4.19.2", "major": True}],
                    },
                    "unchecked": ["Secrets"],
                },
                posted={"error": "The GitHub token can't write to pull requests."},
            ),
            ChangeReview(
                app_id=app.id,
                repo=REPO,
                number=8,
                title="Old",
                head_sha="b" * 40,
                base_ref="main",
                status="failed",
                error="The review stopped on an error. Logs has the detail.",
                created_at=utcnow() - timedelta(days=91),
            ),
            ChangeReview(
                app_id=app.id,
                repo=REPO,
                number=9,
                title="Broken",
                head_sha="c" * 40,
                base_ref="main",
                status="failed",
                error="me/shop has no branch gone.",
            ),
        ]
    )
    db.commit()
    rows = member.get("/api/monitoring/reviews").json()  # members read it too
    assert [r["number"] for r in rows] == [9, NUMBER]
    failed, done = rows
    assert failed["status"] == "failed" and failed["error"] == "me/shop has no branch gone."
    assert failed["items"] == [] and failed["severity"] == "info"
    assert done["url"] == f"https://github.com/{REPO}/pull/{NUMBER}"
    assert done["severity"] == "medium" and done["commit"] == HEAD[:7]
    assert done["items"][0]["code"] == "SF-SEC-705" and "check_id" not in done["items"][0]
    assert done["changed"] == [{**package, "was": "4.19.2", "major": True}]
    assert done["unchecked"] == ["Secrets"] and "can't write" in done["not_posted"]
    # Older than the retention window: removed with the rest.
    assert "change_reviews" in {rule.table for rule in retention.RAW}
    assert maintenance.prune_old_data(db)["change_reviews"] == 1
    assert len(member.get("/api/monitoring/reviews").json()) == 2
