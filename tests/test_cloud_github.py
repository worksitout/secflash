"""Tests for the GitHub repo settings check through a fake GitHub API: what each part reads as
(on, off, unavailable on a private repo, needs more permission), which parts become findings, that
a refused part keeps its findings while the rest runs, that only GET is sent, which repos the job
reads, and the read side (Cloud API, Mark as expected, MCP get_app).

Uses: worker.jobs.cloud (github, run), app.services.repo_settings, respx, tests.helpers.
Used by: pytest.
"""

from typing import Any

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import App, CloudCheck, Job
from app.services.projects import default_project
from app.services.settings import set_setting
from core.codes import resolve
from core.findings import Severity
from tests.helpers import client, setup_admin
from tests.mcp_helpers import _call, _token
from worker.jobs.cloud import github
from worker.jobs.cloud.base import CloudError
from worker.main import run_one
from worker.queue import enqueue

GH = "https://api.github.com"
TOKEN = "github_pat_secret-token-value"
REPO = "acme/shop"
NO_PERMISSION = httpx.Response(
    403, json={"message": "Resource not accessible by personal access token"}
)
PAID = httpx.Response(
    403, json={"message": "Upgrade to GitHub Pro or make this repository public."}
)
ALL_ON = {"status": "enabled"}
ANALYSIS = {
    "secret_scanning": ALL_ON,
    "secret_scanning_push_protection": ALL_ON,
}


def _api(name: str = REPO, *, private: bool = False, **answers: Any) -> None:
    """A repo with everything on, unless a part's answer is given."""
    base = f"{GH}/repos/{name}"
    info = {
        "full_name": name,
        "private": private,
        "default_branch": "main",
        "security_and_analysis": answers.get("analysis", ANALYSIS),
    }
    parts = {
        "": httpx.Response(200, json=info),
        "/rules/branches/main": httpx.Response(200, json=[]),
        "/branches/main/protection": httpx.Response(200, json={"enabled": True}),
        "/vulnerability-alerts": httpx.Response(204),
        "/automated-security-fixes": httpx.Response(200, json={"enabled": True, "paused": False}),
        "/code-scanning/default-setup": httpx.Response(200, json={"state": "configured"}),
        "/code-scanning/analyses": httpx.Response(200, json=[]),
    }
    renamed = {
        "repo": "",
        "rules": "/rules/branches/main",
        "protection": "/branches/main/protection",
        "alerts": "/vulnerability-alerts",
        "updates": "/automated-security-fixes",
        "setup": "/code-scanning/default-setup",
        "analyses": "/code-scanning/analyses",
    }
    for part, path in renamed.items():
        respx.get(base + path).mock(return_value=answers.get(part, parts[path]))


def _ids(findings: list[Any]) -> dict[str, Any]:
    return {f.check_id: f for f in findings}


def _parts(data: dict[str, Any]) -> dict[str, str]:
    return dict(data["repos"][0]["parts"])


@respx.mock
def test_a_repo_with_everything_on_has_no_findings() -> None:
    _api()
    findings, data = github.check(TOKEN, [REPO])
    assert findings == [] and data["skipped"] == []
    assert data["repos"][0] == {
        "repo": REPO,
        "private": False,
        "branch": "main",
        "parts": dict.fromkeys(
            (
                "branch_protection",
                "dependabot_alerts",
                "dependabot_updates",
                "secret_scanning",
                "push_protection",
                "code_scanning",
            ),
            "on",
        ),
    }
    assert {call.request.method for call in respx.calls} == {"GET"}
    assert {call.request.url.host for call in respx.calls} == {"api.github.com"}


@respx.mock
def test_a_public_repo_with_everything_off_gets_one_finding_per_switch() -> None:
    off = {"status": "disabled"}
    _api(
        protection=httpx.Response(404, json={"message": "Branch not protected"}),
        alerts=httpx.Response(404),
        updates=httpx.Response(404),
        analysis={"secret_scanning": off, "secret_scanning_push_protection": off},
        setup=httpx.Response(200, json={"state": "not-configured"}),
        analyses=httpx.Response(404, json={"message": "no analysis found"}),
    )
    findings, data = github.check(TOKEN, [REPO])
    found = _ids(findings)
    # Security updates and push protection wait until the switch before them is on.
    assert set(found) == {
        f"cloud.github.branch_unprotected.{REPO}",
        f"cloud.github.dependabot_alerts_off.{REPO}",
        f"cloud.github.secret_scanning_off.{REPO}",
        f"cloud.github.code_scanning_off.{REPO}",
    }
    assert found[f"cloud.github.dependabot_alerts_off.{REPO}"].severity == Severity.medium
    assert found[f"cloud.github.branch_unprotected.{REPO}"].severity == Severity.info
    assert all(f.location == f"github:{REPO}" for f in findings)
    assert set(_parts(data).values()) == {"off"}


@respx.mock
def test_the_second_switch_is_named_once_the_first_is_on() -> None:
    _api(
        updates=httpx.Response(200, json={"enabled": True, "paused": True}),
        analysis={
            "secret_scanning": ALL_ON,
            "secret_scanning_push_protection": {"status": "disabled"},
        },
    )
    findings, _ = github.check(TOKEN, [REPO])
    assert set(_ids(findings)) == {
        f"cloud.github.dependabot_updates_off.{REPO}",
        f"cloud.github.push_protection_off.{REPO}",
    }


@respx.mock
def test_a_ruleset_counts_as_branch_protection() -> None:
    _api(
        rules=httpx.Response(200, json=[{"type": "non_fast_forward"}]),
        protection=httpx.Response(404, json={"message": "Branch not protected"}),
    )
    findings, data = github.check(TOKEN, [REPO])
    assert findings == [] and _parts(data)["branch_protection"] == "on"


@respx.mock
def test_a_ruleset_that_protects_nothing_does_not_count() -> None:
    _api(
        rules=httpx.Response(200, json=[{"type": "commit_message_pattern"}]),
        protection=httpx.Response(404, json={"message": "Branch not protected"}),
    )
    _, data = github.check(TOKEN, [REPO])
    assert _parts(data)["branch_protection"] == "off"


@respx.mock
def test_code_scanning_from_an_own_workflow_counts() -> None:
    _api(
        setup=httpx.Response(200, json={"state": "not-configured"}),
        analyses=httpx.Response(200, json=[{"id": 1}]),
    )
    findings, data = github.check(TOKEN, [REPO])
    assert findings == [] and _parts(data)["code_scanning"] == "on"


@respx.mock
def test_paid_parts_of_a_private_repo_are_unavailable_never_findings() -> None:
    off = {"status": "disabled"}
    _api(
        private=True,
        protection=PAID,
        analysis={"secret_scanning": off, "secret_scanning_push_protection": off},
        setup=httpx.Response(
            403, json={"message": "Advanced Security must be enabled for this repository."}
        ),
    )
    findings, data = github.check(TOKEN, [REPO])
    assert findings == [] and data["skipped"] == []
    assert _parts(data) == {
        "branch_protection": "unavailable",
        "dependabot_alerts": "on",
        "dependabot_updates": "on",
        "secret_scanning": "unavailable",
        "push_protection": "unavailable",
        "code_scanning": "unavailable",
    }


@respx.mock
def test_a_token_without_the_permissions_says_so_for_each_part() -> None:
    _api(
        protection=NO_PERMISSION,
        alerts=NO_PERMISSION,
        analysis=None,
        setup=NO_PERMISSION,
        analyses=NO_PERMISSION,
    )
    findings, data = github.check(TOKEN, [REPO])
    assert findings == []
    assert set(_parts(data).values()) == {"needs_permission"}
    assert {(p["check"], p["needs"]) for p in data["skipped"]} == {
        ("Branch protection", "Administration: Read-only"),
        ("Dependabot", "Administration: Read-only"),
        ("Secret scanning", "Administration: Read-only"),
        ("Code scanning setup", "Administration: Read-only"),
        ("Code scanning results", "Code scanning alerts: Read-only"),
    }


@respx.mock
def test_one_refused_part_leaves_the_rest_running() -> None:
    _api(
        setup=httpx.Response(200, json={"state": "not-configured"}),
        analyses=NO_PERMISSION,
        alerts=httpx.Response(404),
    )
    findings, data = github.check(TOKEN, [REPO])
    assert set(_ids(findings)) == {f"cloud.github.dependabot_alerts_off.{REPO}"}
    assert _parts(data)["code_scanning"] == "needs_permission"
    assert [(p["check"], p["ids"]) for p in data["skipped"]] == [
        ("Code scanning results", [f"cloud.github.code_scanning_off.{REPO}"])
    ]


@respx.mock
def test_a_repo_the_token_cannot_see_is_named_and_the_others_are_read() -> None:
    _api()
    _api("acme/hidden", repo=httpx.Response(404, json={"message": "Not Found"}))
    findings, data = github.check(TOKEN, ["acme/hidden", REPO, "not a repo"])
    assert findings == [] and [r["repo"] for r in data["repos"]] == [REPO]
    assert [(p["check"], p["needs"]) for p in data["skipped"]] == [
        ("acme/hidden", "Repository access")
    ]


@respx.mock
@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(401, json={"message": "Bad credentials"}),
        httpx.Response(403, json={"message": "API rate limit exceeded"}),
        httpx.Response(403, headers={"x-ratelimit-remaining": "0"}, json={}),
        httpx.Response(500),
    ],
)
def test_a_dead_token_a_rate_limit_or_an_error_fails_the_whole_check(
    answer: httpx.Response,
) -> None:
    _api(alerts=answer)
    with pytest.raises(CloudError) as caught:
        github.check(TOKEN, [REPO])
    assert TOKEN not in str(caught.value)


def test_each_finding_kind_has_its_own_code() -> None:
    codes = [resolve(f"cloud.github.{kind}.{REPO}").code for kind in github.found.KINDS]
    assert codes == [f"SF-CLD-60{n}" for n in range(1, 7)]


def _app(db: Session, name: str, repo: str | None, **fields: Any) -> App:
    host = f"{name}.example"
    app = App(
        project_id=default_project(db).id,
        name=name,
        url=f"https://{host}",
        host=host,
        repo=repo,
        **{"status": "active", **fields},
    )
    db.add(app)
    db.commit()
    return app


def _check(db: Session) -> CloudCheck:
    enqueue(db, "cloud_check", {"provider": "github"}, max_attempts=1)
    db.commit()
    while run_one(db):
        pass
    db.expire_all()
    row = db.get(CloudCheck, "github")
    assert row is not None
    return row


@respx.mock
def test_the_job_reads_the_repos_of_open_apps_once_each(db: Session) -> None:
    set_setting(db, "github_token", TOKEN)
    shop = _app(db, "shop", REPO)
    _app(db, "docs", REPO)
    _app(db, "waiting", "acme/pending", status="pending")
    _app(db, "preview", "acme/preview", parent_id=shop.id)
    _app(db, "plain", None)
    _api(alerts=httpx.Response(404))
    row = _check(db)
    assert row.status == "done", row.error
    assert [r["repo"] for r in row.data["repos"]] == [REPO]
    assert [f["check_id"] for f in row.findings] == [f"cloud.github.dependabot_alerts_off.{REPO}"]
    assert TOKEN not in str(row.findings) + str(row.data)


@respx.mock
def test_a_part_that_turns_unreadable_keeps_its_finding(db: Session) -> None:
    set_setting(db, "github_token", TOKEN)
    _app(db, "shop", REPO)
    _api(alerts=httpx.Response(404))
    _check(db)
    _api(alerts=NO_PERMISSION)
    row = _check(db)
    assert row.status == "done"
    assert [f["check_id"] for f in row.findings] == [f"cloud.github.dependabot_alerts_off.{REPO}"]
    assert row.data["repos"][0]["parts"]["dependabot_alerts"] == "needs_permission"


def _saved(db: Session) -> dict[str, Any]:
    finding = {
        "check_id": f"cloud.github.dependabot_alerts_off.{REPO}",
        "category": "security",
        "severity": "medium",
        "title": f"{REPO} has Dependabot alerts off",
        "location": f"github:{REPO}",
    }
    other = {**finding, "location": "github:acme/other"}
    parts = {"dependabot_alerts": "off", "code_scanning": "unavailable"}
    row = {"repo": REPO, "private": True, "branch": "main", "parts": parts}
    db.add(
        CloudCheck(
            provider="github", status="done", findings=[finding, other], data={"repos": [row]}
        )
    )
    set_setting(db, "github_token", TOKEN)
    db.commit()
    return finding


def test_cloud_api_lists_github_with_codes_and_takes_a_mark(db: Session) -> None:
    c = client()
    setup_admin(c)
    finding = _saved(db)
    row = next(r for r in c.get("/api/cloud").json() if r["provider"] == "github")
    assert row["connected"] is True and row["name"] == "GitHub"
    assert {f["code"] for f in row["findings"]} == {"SF-CLD-602"}
    assert row["data"]["repos"][0]["parts"]["code_scanning"] == "unavailable"
    mark = {"scope": "cloud:github", "check_id": finding["check_id"], "location": f"github:{REPO}"}
    assert c.post("/api/expected", json={**mark, "expected": True}).status_code == 200
    row = next(r for r in c.get("/api/cloud").json() if r["provider"] == "github")
    assert [f["location"] for f in row["findings"]] == ["github:acme/other"]
    assert [f["location"] for f in row["expected"]] == [f"github:{REPO}"]
    assert TOKEN not in str(row)


def test_mcp_get_app_has_the_repo_settings_and_starts_nothing(
    mcp_http: TestClient, db: Session
) -> None:
    _, token, _ = _token("read")
    _saved(db)
    app = _app(db, "shop", REPO)
    unread = _app(db, "new", "acme/new")
    bare = _app(db, "plain", None)
    jobs = db.query(Job).count()
    ok, out = _call(mcp_http, token, "get_app", app_id=app.id, sections=["repo_settings"])
    assert ok, out
    settings = out["repo_settings"]
    assert settings["state"] == "checked" and settings["private"] is True
    assert settings["parts"] == {"dependabot_alerts": "off", "code_scanning": "unavailable"}
    assert [(f["code"], f["location"]) for f in settings["findings"]] == [
        ("SF-CLD-602", f"github:{REPO}")
    ]
    ok, out = _call(mcp_http, token, "get_app", app_id=unread.id, sections=["repo_settings"])
    assert ok and out["repo_settings"] == {"repo": "acme/new", "state": "not_checked"}
    ok, out = _call(mcp_http, token, "get_app", app_id=bare.id, sections=["repo_settings"])
    assert ok and out["repo_settings"] == {"state": "no_repo"}
    ok, plain = _call(mcp_http, token, "get_app", app_id=app.id)
    assert ok and "repo_settings" not in plain
    assert db.query(Job).count() == jobs
    assert TOKEN not in str(out)
