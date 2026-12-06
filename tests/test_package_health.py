"""Tests for package health: the OpenSSF Scorecard client and the daily lookup job against
recorded answers (tests/fixtures/scorecard: Scorecard for express, lodash and busboy, npm's and
PyPI's pages for the repo address), never a live call. Off by default and nothing sent while off,
one question per repo, a 429 ends the run; the Settings switch (admins only) and the Health
column and Low health filter on Dependencies.
Uses: worker.jobs.threats.health, app.services.package_health, tests.helpers,
tests.threat_fakes. Used by: pytest.
"""

import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import InventoryItem, Job, PackageHealth
from app.services import package_health
from tests.helpers import client, invite_user, setup_admin
from tests.threat_fakes import add_app
from worker.jobs.threats import health

RECORDED = Path(__file__).parent / "fixtures" / "scorecard"


def load(name: str) -> dict[str, Any]:
    return json.loads((RECORDED / name).read_text(encoding="utf-8"))


ANSWERS = {
    "https://registry.npmjs.org/express/latest": load("npm_express.json"),
    "https://registry.npmjs.org/busboy/latest": load("npm_busboy.json"),
    "https://registry.npmjs.org/lodash/latest": {"repository": "github:lodash/lodash"},
    "https://registry.npmjs.org/lodash.merge/latest": {
        "repository": {"url": "git+https://github.com/lodash/lodash.git"}
    },
    "https://registry.npmjs.org/%40acme%2Fui-kit/latest": None,  # 404: a private package
    "https://pypi.org/pypi/requests/json": load("pypi_requests.json"),
    "https://api.securityscorecards.dev/projects/github.com/expressjs/express": load(
        "express.json"
    ),
    "https://api.securityscorecards.dev/projects/github.com/lodash/lodash": load("lodash.json"),
    "https://api.securityscorecards.dev/projects/github.com/mscdex/busboy": load("busboy.json"),
    "https://api.securityscorecards.dev/projects/github.com/psf/requests": None,
}


class Recorded:
    """An httpx transport that answers from ANSWERS and keeps what was asked."""

    def __init__(self, limit_at: str = "") -> None:
        self.asked: list[str] = []
        self.limit_at = limit_at

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.asked.append(url)
        if url == self.limit_at:
            return httpx.Response(429)
        body = ANSWERS.get(url)
        return httpx.Response(404) if body is None else httpx.Response(200, json=body)


def fake_client(transport: Recorded) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(transport), headers=health.HEADERS)


def item(db: Session, app_id: int, name: str, ecosystem: str = "npm") -> None:
    db.add(
        InventoryItem(
            source_type="app_sbom",
            source_id=app_id,
            ecosystem=ecosystem,
            name=name,
            version="1.0.0",
            purl=f"pkg:{ecosystem.lower()}/{name}@1.0.0",
            exposure="shipped",
        )
    )
    db.commit()


def shop(db: Session) -> int:
    app = add_app(db, linked=True)
    for name in ("express", "lodash", "lodash.merge", "busboy", "@acme/ui-kit"):
        item(db, app.id, name)
    item(db, app.id, "requests", "PyPI")
    item(db, app.id, "github.com/gin-gonic/gin/binding", "Go")
    return app.id


def test_off_by_default_and_nothing_is_sent_while_off(db: Session) -> None:
    shop(db)
    assert package_health.is_on(db) is False
    asked = Recorded()
    health.run_health(db, client=fake_client(asked))
    assert asked.asked == []
    health.queue_due_health(db)
    assert db.scalar(select(Job).where(Job.kind == health.KIND)) is None


def test_scores_are_looked_up_once_per_repo_and_kept(db: Session) -> None:
    shop(db)
    package_health.set_on(db, True)
    asked = Recorded()
    health.run_health(db, client=fake_client(asked))
    rows = {r.name: r for r in db.scalars(select(PackageHealth))}
    assert rows["express"].repo == "github.com/expressjs/express"
    assert rows["express"].state == "scored"
    assert rows["express"].score == 8.9
    assert rows["busboy"].repo == "github.com/mscdex/busboy"  # from git+ssh://git@github.com/...
    assert rows["busboy"].checks["Code-Review"] == 0
    assert rows["requests"].repo == "github.com/psf/requests"
    assert rows["requests"].state == "not_scored"  # Scorecard answered 404
    assert rows["@acme/ui-kit"].state == "unlisted"  # the registry doesn't know it
    assert rows["github.com/gin-gonic/gin/binding"].repo == "github.com/gin-gonic/gin"
    # lodash and lodash.merge share one repo: Scorecard is asked once.
    lodash = [u for u in asked.asked if u.endswith("/github.com/lodash/lodash")]
    assert len(lodash) == 1
    assert rows["lodash.merge"].score == rows["lodash"].score == 6.5
    # Only package names to the registries, only repo addresses to Scorecard.
    for url in asked.asked:
        host = httpx.URL(url).host
        assert host in ("registry.npmjs.org", "pypi.org", "api.securityscorecards.dev")
    assert package_health.last_at(db) != ""


def test_a_fresh_answer_is_not_asked_again(db: Session) -> None:
    shop(db)
    package_health.set_on(db, True)
    health.run_health(db, client=fake_client(Recorded()))
    again = Recorded()
    health.run_health(db, client=fake_client(again), now=utcnow() + timedelta(days=1))
    asked_scores = [u for u in again.asked if "securityscorecards" in u]
    asked_repos = [u for u in again.asked if "registry.npmjs.org/express" in u]
    assert asked_scores == []
    assert asked_repos == []
    later = Recorded()
    health.run_health(db, client=fake_client(later), now=utcnow() + timedelta(days=8))
    assert any(u.endswith("/github.com/expressjs/express") for u in later.asked)


def test_a_rate_limit_ends_the_run_and_keeps_what_it_had(db: Session) -> None:
    shop(db)
    package_health.set_on(db, True)
    limit = "https://api.securityscorecards.dev/projects/github.com/expressjs/express"
    health.run_health(db, client=fake_client(Recorded(limit_at=limit)))
    row = db.get(PackageHealth, ("npm", "express"))
    assert row is not None
    assert row.repo == "github.com/expressjs/express"
    assert row.score is None


def test_the_job_is_queued_daily_only_while_on(db: Session) -> None:
    shop(db)
    package_health.set_on(db, True)
    health.queue_due_health(db)
    assert db.scalar(select(Job).where(Job.kind == health.KIND)) is not None
    db.query(Job).delete()
    package_health.note_run(db, utcnow())
    db.commit()
    health.queue_due_health(db)
    assert db.scalar(select(Job).where(Job.kind == health.KIND)) is None


def test_repo_addresses_and_notes() -> None:
    assert health.repo_of("git+https://github.com/a/b.git") == "github.com/a/b"
    assert health.repo_of("git+ssh://git@github.com/a/b.git#main") == "github.com/a/b"
    assert health.repo_of("github:a/b") == ""  # npm's shorthand isn't followed
    assert health.repo_of("https://gitlab.com/g/p") == "gitlab.com/g/p"
    assert health.repo_of("https://example.com") == ""
    assert health.npm_repo(load("npm_express.json")) == "github.com/expressjs/express"
    assert health.pypi_repo(load("pypi_requests.json")) == "github.com/psf/requests"
    score, checks = health.scorecard(load("busboy.json"))
    assert score == 2.8
    assert (
        package_health.note(checks) == "No code review · no recent activity · branch not protected"
    )
    _, good = health.scorecard(load("express.json"))
    assert package_health.note(good) == "Reviewed, maintained"


def admin() -> Any:
    c = client()
    setup_admin(c)
    return c


def test_settings_switch_is_admin_only(db: Session) -> None:
    c = admin()
    assert c.get("/api/settings/package-health").json() == {
        "on": False,
        "last_at": "",
        "packages": 0,
    }
    member, _ = invite_user(c)
    assert member.get("/api/settings/package-health").status_code == 403
    assert member.put("/api/settings/package-health", json={"on": True}).status_code == 403
    r = c.put("/api/settings/package-health", json={"on": True})
    assert r.status_code == 200
    assert r.json()["on"] is True
    assert package_health.is_on(db) is True


def test_dependencies_show_health_and_filter_low_health_only_while_on(db: Session) -> None:
    app_id = shop(db)
    package_health.set_on(db, True)
    health.run_health(db, client=fake_client(Recorded()))
    c = admin()
    body = c.get(f"/api/apps/{app_id}/inventory/dependencies").json()
    rows = {r["name"]: r for r in body["items"]}
    assert rows["express"]["health"]["score"] == 8.9
    assert rows["express"]["health"]["code_review"] == 10
    assert rows["express"]["health"]["signed_releases"] is None  # -1: no releases to judge
    assert rows["busboy"]["health"]["note"].startswith("No code review")
    assert rows["@acme/ui-kit"]["health"]["state"] == "unlisted"
    assert rows["requests"]["health"] == {**rows["requests"]["health"], "state": "not_scored",
                                          "score": None}  # fmt: skip
    assert body["counts"]["low_health"] == 1
    assert body["health_ready"] is True
    low = c.get(f"/api/apps/{app_id}/inventory/dependencies?filter=low_health").json()
    assert [r["name"] for r in low["items"]] == ["busboy"]
    package_health.set_on(db, False)
    db.commit()
    off = c.get(f"/api/apps/{app_id}/inventory/dependencies").json()
    assert off["health_ready"] is False
    assert all(r["health"] is None for r in off["items"])
