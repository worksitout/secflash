"""Tests for the Cloud page's one read, GET /api/cloud/overview: the four groups with their state,
count, last read and rows. The repo groups from a code scan's result and its open issues (one
job run end to end on a local git repo with Trivy's image read faked, the rest from stored
results): a part with nothing collapses, one that couldn't be checked says why, issues land in
the right group, a base image carries its packages and its issue. Accounts and servers are
summed from their own rows. A project narrows the repo groups; members can read it; logged out
can't.

Uses: app.routes.cloud, app.services.cloud_overview, worker.jobs (code_scan, code_github,
cloud_setup), respx, git, tests.helpers. Used by: pytest.
"""

import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import CheckResult, CloudCheck, Finding, Server, ServerAudit, ServerProtection
from app.services.github import API
from app.services.settings import set_setting
from core.findings import fingerprint
from tests.helpers import client, invite_user, setup_admin
from worker.jobs import code_github
from worker.jobs.cloud_setup import images
from worker.main import run_one

REPO = "me/shop"
NOW = datetime(2026, 11, 11, 9, 0, tzinfo=UTC)


def _admin() -> TestClient:
    c = client()
    setup_admin(c)
    return c


def _github(repo: str = REPO) -> None:
    respx.get(f"{API}/repos/{repo}").mock(
        return_value=httpx.Response(
            200, json={"full_name": repo, "default_branch": "main", "size": 10}
        )
    )
    respx.get(f"{API}/repos/{repo}/branches/main").mock(
        return_value=httpx.Response(200, json={"name": "main"})
    )


def _app(c: TestClient, url: str = "https://shop.example", repo: str | None = REPO) -> int:
    c.put("/api/settings", json={"github_token": "github_pat_TEST"})
    with respx.mock:
        _github(repo or REPO)
        app = c.post("/api/apps", json={"url": url}).json()
        if repo:
            assert c.patch(f"/api/apps/{app['id']}", json={"repo": repo}).status_code == 200
    return int(app["id"])


def _result(db: Session, app_id: int, data: dict[str, Any], repo: str = REPO) -> None:
    db.add(CheckResult(app_id=app_id, source="code_scan", data={"repo": repo, **data}))
    db.commit()


def _issue(
    db: Session,
    app_id: int,
    check_id: str,
    file: str,
    severity: str = "medium",
    status: str = "open",
) -> int:
    location = f"{REPO}/{file}#{check_id}"
    row = Finding(
        app_id=app_id,
        fingerprint=fingerprint(app_id, check_id, location),
        source="code_scan",
        check_id=check_id,
        category="code",
        severity=severity,
        title=f"{check_id} in {file}",
        location=location,
        evidence={"file": file},
        status=status,
    )
    db.add(row)
    db.commit()
    return row.id


SCANNERS = {"zizmor": "ran: 2 files, 1 found", "trivy": "ran: 1 found"}
IMAGE = {
    "image": "node:20-bookworm",
    "registry": "docker.io",
    "tag": "20-bookworm",
    "state": "scanned",
    "reason": "",
    "os": "debian 12.5",
    "end_of_life": False,
    "packages": 1,
    "advisories": 2,
    "counts": {"critical": 0, "high": 1, "medium": 1, "low": 0},
    "exploited": 0,
    "severity": "high",
    "top": [
        {
            "name": "openssl",
            "version": "3.0.11-1",
            "fixed_version": "3.0.15-1",
            "severity": "high",
            "advisories": 2,
            "exploited": 0,
            "top": [
                {
                    "id": "CVE-2024-0001",
                    "severity": "high",
                    "title": "openssl: bad",
                    "fixed_version": "3.0.15-1",
                    "link": "https://example.com/CVE-2024-0001",
                    "exploited": False,
                }
            ],
        }
    ],
    "newer": [
        {
            "image": "node:24-bookworm",
            "os": "debian 12.9",
            "advisories": 0,
            "packages": 0,
            "fewer": 2,
            "exploited": 0,
        }
    ],
    "file": "Dockerfile",
    "line": 1,
    "stage": "final stage",
}
SETUP = {
    "hosting": [
        {
            "file": "vercel.json",
            "host": "Vercel",
            "headers": ["X-Frame-Options"],
            "crons": [
                {"path": "/api/cron", "schedule": "0 5 * * *", "file": None, "state": "unknown"},
                {
                    "path": "/api/sync",
                    "schedule": "*/15 * * * *",
                    "file": "api/sync.ts",
                    "state": "open",
                },
            ],
            "found": 1,
        }
    ],
    "dockerfiles": [{"file": "Dockerfile", "stages": 1, "found": 1}],
    "compose": [{"file": "docker-compose.yml", "services": 2, "found": 1}],
    "images": [IMAGE],
    "unread": [],
}


def _overview(c: TestClient, **params: Any) -> dict[str, Any]:
    r = c.get("/api/cloud/overview", params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _parts(group: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {p["id"]: p for p in group["parts"]}


def test_nothing_connected_collapses_every_group(db: Session) -> None:
    c = _admin()
    out = _overview(c)
    assert out["setup_files"]["state"] == "nothing"
    assert out["setup_files"]["note"] == "No app has a repo connected."
    assert out["containers"]["state"] == "nothing"
    assert (out["accounts"]["state"], out["accounts"]["note"]) == (
        "nothing",
        "No hosting account connected.",
    )
    assert [p["connected"] for p in out["accounts"]["providers"]] == [False] * 11
    # The box SecFlash runs on is listed, and was never audited.
    assert out["servers"]["state"] == "not_checked"
    (local,) = out["servers"]["servers"]
    assert local["is_local"] is True and local["status"] is None
    assert out["servers"]["unchecked"] == [f"{local['name']}: not audited yet."]
    assert client().get("/api/cloud/overview").status_code == 401


def test_an_app_never_scanned_says_so_once(db: Session) -> None:
    c = _admin()
    app_id = _app(c)
    out = _overview(c)
    group = out["setup_files"]
    assert group["state"] == "not_checked" and group["read_at"] is None
    assert group["unchecked"] == ["shop.example: no code scan has read its repo yet."]
    assert out["containers"]["state"] == "not_checked"
    # A result of another repo (the app's repo changed since) is not this repo's.
    _result(db, app_id, {"setup": SETUP}, "me/old")
    assert _overview(c)["containers"]["state"] == "not_checked"


def test_issues_land_in_their_group_with_state_and_count(db: Session) -> None:
    c = _admin()
    app_id = _app(c)
    _result(db, app_id, {"scanners": SCANNERS, "setup": SETUP})
    _issue(db, app_id, "code.workflow.unpinned-uses", ".github/workflows/ci.yml")
    _issue(db, app_id, "code.workflow.excessive-permissions", ".github/workflows/ci.yml", "info")
    _issue(db, app_id, "code.hosting.secret", "vercel.json")
    _issue(db, app_id, "code.hosting.cors_wildcard", "vercel.json", status="fixed")
    _issue(db, app_id, "code.config.DS-0002", "Dockerfile")
    _issue(db, app_id, "code.compose.db_port", "docker-compose.yml", "critical")
    held = _issue(db, app_id, "code.image.holes", "Dockerfile")
    _issue(db, app_id, "code.secret.github-pat", "config.js", "critical")  # no part of this page
    out = _overview(c)

    files = out["setup_files"]
    assert (files["state"], files["to_fix"], files["unchecked"]) == ("issues", 2, [])
    assert files["read_at"] is not None
    parts = _parts(files)
    assert list(parts) == ["workflows", "hosting", "infrastructure"]
    workflows = parts["workflows"]
    # "Good to know" rows are listed, not counted; the worst comes first.
    assert (workflows["state"], workflows["to_fix"]) == ("issues", 1)
    assert [i["check_id"] for i in workflows["issues"]] == [
        "code.workflow.unpinned-uses",
        "code.workflow.excessive-permissions",
    ]
    assert workflows["issues"][0]["app_name"] == "shop.example"
    assert workflows["issues"][0]["code"].startswith("SF-SEC-8")
    hosting = parts["hosting"]
    assert [i["check_id"] for i in hosting["issues"]] == ["code.hosting.secret"]  # fixed: gone
    assert hosting["issues"][0]["code"] == "SF-CLD-802"
    assert hosting["files"] == [
        {
            "app_id": app_id,
            "app_name": "shop.example",
            "file": "vercel.json",
            "host": "Vercel",
            "headers": ["X-Frame-Options"],
            "crons": SETUP["hosting"][0]["crons"],
        }
    ]
    # Trivy ran and reported no Terraform or Kubernetes rule: one line, no claim such files exist.
    infra = parts["infrastructure"]
    assert (infra["state"], infra["issues"]) == ("nothing", [])
    assert infra["note"] == "Nothing found in Terraform, CloudFormation, Helm or Kubernetes files."

    box = out["containers"]
    assert (box["state"], box["to_fix"], box["files"]) == ("issues", 3, 2)
    # Trivy's Dockerfile rule sits with the containers; the image's holes are its own row.
    assert [i["check_id"] for i in box["issues"]] == ["code.compose.db_port", "code.config.DS-0002"]
    (image,) = box["images"]
    assert (image["image"], image["state"], image["stage"]) == (
        "node:20-bookworm",
        "scanned",
        "final stage",
    )
    assert (image["app_name"], image["issue_id"], image["packages"]) == ("shop.example", held, 1)
    assert image["top"][0]["top"][0]["id"] == "CVE-2024-0001"
    assert image["newer"] == IMAGE["newer"]


def test_a_scan_from_before_scheduled_jobs_were_read_lists_none(db: Session) -> None:
    c = _admin()
    app_id = _app(c)
    old = {"file": "vercel.json", "host": "Vercel", "headers": [], "found": 0}
    _result(db, app_id, {"scanners": SCANNERS, "setup": {**SETUP, "hosting": [old]}})
    (file,) = _parts(_overview(c)["setup_files"])["hosting"]["files"]
    assert file["crons"] == []


def test_a_terraform_rule_is_an_infrastructure_issue(db: Session) -> None:
    c = _admin()
    app_id = _app(c)
    _result(db, app_id, {"scanners": SCANNERS, "setup": {**SETUP, "hosting": [], "images": []}})
    _issue(db, app_id, "code.config.AVD-AWS-0086", "infra/main.tf")
    parts = _parts(_overview(c)["setup_files"])
    assert parts["infrastructure"]["state"] == "issues"
    assert [i["check_id"] for i in parts["infrastructure"]["issues"]] == [
        "code.config.AVD-AWS-0086"
    ]
    assert parts["hosting"]["state"] == "nothing" and parts["hosting"]["note"].startswith(
        "No vercel"
    )
    assert parts["workflows"]["state"] == "clear"


def test_a_tool_that_didnt_run_is_couldnt_check_not_clear(db: Session) -> None:
    c = _admin()
    app_id = _app(c)
    scanners = {"zizmor": "not installed", "trivy": "failed: trivy exited 1: boom"}
    _result(db, app_id, {"scanners": scanners})  # a scan from before the setup files step
    out = _overview(c)
    parts = _parts(out["setup_files"])
    assert {p["state"] for p in parts.values()} == {"not_checked"}
    assert parts["workflows"]["unchecked"] == [
        "shop.example: zizmor isn't installed in the worker."
    ]
    assert parts["infrastructure"]["unchecked"] == ["shop.example: Trivy didn't finish."]
    assert "before these checks" in parts["hosting"]["unchecked"][0]
    assert (
        out["setup_files"]["state"] == "not_checked" and len(out["setup_files"]["unchecked"]) == 3
    )
    assert out["containers"]["state"] == "not_checked"
    # An issue still open from an earlier scan outranks "couldn't check".
    _issue(db, app_id, "code.workflow.unpinned-uses", ".github/workflows/ci.yml")
    assert _parts(_overview(c)["setup_files"])["workflows"]["state"] == "issues"


def test_a_repo_with_no_containers_collapses_that_group(db: Session) -> None:
    c = _admin()
    app_id = _app(c)
    empty = {"hosting": [], "dockerfiles": [], "compose": [], "images": [], "unread": []}
    _result(
        db,
        app_id,
        {"scanners": {"zizmor": "no workflow files", "trivy": "ran: 0 found"}, "setup": empty},
    )
    out = _overview(c)
    assert out["containers"]["state"] == "nothing"
    assert out["containers"]["note"] == "No Dockerfile or compose file in the repo."
    assert out["setup_files"]["state"] == "nothing"
    assert _parts(out["setup_files"])["workflows"]["note"] == "No workflow files in the repo."


def test_an_image_that_wasnt_read_keeps_its_reason(db: Session) -> None:
    c = _admin()
    app_id = _app(c)
    refused = {
        "image": "registry.internal.example/base:1",
        "state": "refused",
        "reason": images.NOT_PUBLIC,
        "file": "Dockerfile",
        "line": 1,
        "stage": "final stage",
    }
    _result(db, app_id, {"scanners": SCANNERS, "setup": {**SETUP, "images": [refused]}})
    box = _overview(c)["containers"]
    (image,) = box["images"]
    assert (image["state"], image["reason"], image["top"]) == ("refused", images.NOT_PUBLIC, [])
    assert image["issue_id"] is None and box["state"] == "clear"
    assert image["newer"] == []  # also a row from a scan before newer tags were read


def test_a_project_narrows_the_repo_groups_and_members_can_read(db: Session) -> None:
    c = _admin()
    first = _app(c)
    other = c.post("/api/projects", json={"name": "Second"}).json()["id"]
    second = _app(c, "https://blog.example", "me/blog")
    assert c.patch(f"/api/apps/{second}", json={"project_id": other}).status_code == 200
    _result(db, first, {"scanners": SCANNERS, "setup": SETUP})
    _result(db, second, {"scanners": SCANNERS, "setup": SETUP}, "me/blog")
    _issue(db, first, "code.container.secret", "Dockerfile")
    _issue(db, second, "code.container.add_url", "Dockerfile")
    everything = _overview(c)["containers"]
    assert everything["to_fix"] == 2 and len(everything["images"]) == 2
    assert {i["app_name"] for i in everything["issues"]} == {"shop.example", "blog.example"}
    narrowed = _overview(c, project_id=other)["containers"]
    assert [i["check_id"] for i in narrowed["issues"]] == ["code.container.add_url"]
    assert [i["app_name"] for i in narrowed["images"]] == ["blog.example"]
    member, _ = invite_user(c)
    assert member.get("/api/cloud/overview").status_code == 200


def test_accounts_are_summed_from_the_hosting_rows(db: Session) -> None:
    c = _admin()
    set_setting(db, "vercel_token", "tok-vercel")
    set_setting(db, "cloudflare_token", "tok-cloudflare")
    findings = [
        {
            "check_id": "cloud.vercel.no_protection.shop",
            "severity": "medium",
            "title": "a",
            "location": "shop",
        },
        {
            "check_id": "cloud.vercel.note.shop",
            "severity": "info",
            "title": "b",
            "location": "shop",
        },
    ]
    db.add(CloudCheck(provider="vercel", status="done", findings=findings, checked_at=NOW))
    db.commit()
    group = _overview(c)["accounts"]
    assert (group["state"], group["to_fix"]) == ("issues", 1)
    assert group["read_at"].startswith("2026-11-11T09:00")
    assert group["unchecked"] == ["Cloudflare: not checked yet."]
    rows = {p["provider"]: p for p in group["providers"]}
    assert (rows["vercel"]["connected"], rows["vercel"]["to_fix"]) == (True, 1)
    assert rows["hetzner"]["connected"] is False
    # Marked as expected: no longer something to fix. A failed check is "couldn't check".
    marked = c.post(
        "/api/expected",
        json={"scope": "cloud:vercel", "check_id": findings[0]["check_id"], "location": "shop"},
    )
    assert marked.status_code == 200, marked.text
    db.add(CloudCheck(provider="cloudflare", status="failed", error="401", checked_at=NOW))
    db.commit()
    group = _overview(c)["accounts"]
    assert (group["state"], group["to_fix"]) == ("not_checked", 0)
    assert "Cloudflare: the last check failed." in group["unchecked"]


def test_the_accounts_head_counts_rows_not_findings(db: Session) -> None:
    """142 functions of one kind are one row on the card, so one thing to fix in the head."""
    c = _admin()
    set_setting(db, "supabase_token", "tok-supabase")

    def function(n: int, project: str, severity: str = "medium") -> dict[str, str]:
        return {
            "check_id": f"cloud.supabase.authenticated_security_definer_function_executable.fn{n}",
            "category": "security",
            "severity": severity,
            "title": f"{project}: Function Search Path Mutable",
            "location": f"supabase:{project}",
        }

    findings = [function(n, "Shop") for n in range(142)]
    db.add(CloudCheck(provider="supabase", status="done", findings=findings, checked_at=NOW))
    db.commit()
    group = _overview(c)["accounts"]
    assert (group["state"], group["to_fix"]) == ("issues", 1)
    assert {p["provider"]: p["to_fix"] for p in group["providers"]}["supabase"] == 1
    listed = next(r for r in c.get("/api/cloud").json() if r["provider"] == "supabase")
    assert len(listed["findings"]) == 142 and len({f["kind"] for f in listed["findings"]}) == 1
    # A second project is a second row; a row counts by its worst finding, so one of info only
    # doesn't, and an info finding inside a row to fix changes nothing.
    row = db.get(CloudCheck, "supabase")
    assert row is not None
    row.findings = [
        *findings,
        function(900, "Shop", "info"),
        function(901, "Blog", "info"),
        function(902, "Blog", "critical"),
        function(903, "Notes", "info"),
    ]
    db.commit()
    group = _overview(c)["accounts"]
    assert (group["state"], group["to_fix"]) == ("issues", 2)


def test_servers_are_a_short_summary_of_the_newest_audit(db: Session) -> None:
    c = _admin()
    _overview(c)  # lists the local box
    local = db.query(Server).filter_by(is_local=True).one()
    findings = [
        {
            "check_id": "server.reboot_needed",
            "severity": "medium",
            "title": "r",
            "location": local.host,
        },
        {
            "check_id": "server.package.openssl",
            "severity": "critical",
            "title": "p",
            "location": local.host,
        },
        {
            "check_id": "server.packages.other",
            "severity": "info",
            "title": "o",
            "location": local.host,
        },
    ]
    data = {
        "kernel": {"running": "6.1.0-1", "newest": "6.1.0-2", "reboot_needed": True},
        "packages": {"checked": True, "packages": 7, "fixable": 12},
    }
    db.add(
        ServerAudit(
            server_id=local.id, status="done", findings=findings, data=data, finished_at=NOW
        )
    )
    db.add(ServerProtection(server_id=local.id, protection_id="crowdsec", status="on"))
    db.add(ServerProtection(server_id=local.id, protection_id="fail2ban", status="off"))
    remote = Server(name="edge", host="edge.example")
    db.add(remote)
    db.commit()
    db.add(ServerAudit(server_id=remote.id, status="done", findings=[], data={}, finished_at=NOW))
    db.commit()
    group = _overview(c)["servers"]
    assert (group["state"], group["to_fix"], group["unchecked"]) == ("issues", 2, [])
    first, second = group["servers"]
    assert (first["id"], first["status"], first["to_fix"]) == (local.id, "done", 2)
    assert (first["packages_to_update"], first["reboot_needed"]) == (7, True)
    assert first["protections_on"] >= 1 and first["protections_off"] >= 1
    # A server only seen from outside: what's inside isn't known, and isn't guessed.
    assert (second["name"], second["packages_to_update"], second["reboot_needed"]) == (
        "edge",
        None,
        None,
    )
    # A newer audit that failed keeps the last good one's numbers and says so.
    db.add(ServerAudit(server_id=remote.id, status="failed", error="timeout"))
    db.commit()
    group = _overview(c)["servers"]
    assert group["servers"][1]["status"] == "failed"
    assert group["unchecked"] == ["edge: the last audit failed."]


def _git(*args: str, cwd: Path) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)  # noqa: S603, S607


@respx.mock
def test_a_code_scan_fills_the_groups(
    db: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The job end to end on a local repo; Trivy's image read answers from a canned report."""
    if shutil.which("git") is None:
        pytest.skip("git not installed")
    repo = tmp_path / "origin"
    repo.mkdir()
    _git("init", "-q", "-b", "main", cwd=repo)
    _git("config", "user.email", "dev@example.com", cwd=repo)
    _git("config", "user.name", "Dev", cwd=repo)
    (repo / "Dockerfile").write_text("FROM node:20-bookworm\nUSER node\nHEALTHCHECK CMD true\n")
    (repo / "docker-compose.yml").write_text(
        "services:\n  db:\n    image: postgres:16.4\n    mem_limit: 1g\n"
        '    ports:\n      - "5432:5432"\n'
    )
    (repo / "fly.toml").write_text('app = "shop"\n[http_service]\n  internal_port = 8080\n')
    _git("add", "-A", cwd=repo)
    _git("commit", "-qm", "first", cwd=repo)
    monkeypatch.setattr(code_github, "clone_url", lambda name: str(repo))
    report = {
        "Metadata": {"OS": {"Family": "debian", "Name": "12.5"}},
        "Results": [
            {
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-0001",
                        "PkgName": "openssl",
                        "InstalledVersion": "3.0.11-1",
                        "FixedVersion": "3.0.15-1",
                        "Severity": "HIGH",
                    }
                ]
            }
        ],
    }
    asked: list[str] = []

    def fake(ref: images.Ref, scratch: Path, mode: str = images.PLAIN) -> dict[str, Any]:
        asked.append(ref.full)
        return report

    monkeypatch.setattr(images, "run_trivy", fake)
    c = _admin()
    c.put("/api/settings", json={"github_token": "github_pat_TEST"})
    _github()
    app = c.post("/api/apps", json={"url": "https://shop.example"}).json()
    assert c.patch(f"/api/apps/{app['id']}", json={"repo": REPO}).status_code == 200
    c.post("/api/scans", json={"app_id": app["id"], "kinds": ["code_scan"]})
    while run_one(db):
        pass
    # The Dockerfile's base image, then the image the compose file names.
    assert asked == ["docker.io/library/node:20-bookworm", "docker.io/library/postgres:16.4"]
    out = _overview(c)
    hosting = _parts(out["setup_files"])["hosting"]
    assert [i["code"] for i in hosting["issues"]] == ["SF-CLD-803"]
    assert hosting["files"][0]["host"] == "Fly.io" and hosting["files"][0]["headers"] is None
    box = out["containers"]
    assert box["files"] == 2 and "SF-CLD-908" in [i["code"] for i in box["issues"]]
    image = next(i for i in box["images"] if i["image"] == "node:20-bookworm")
    assert (image["image"], image["os"], image["packages"], image["severity"]) == (
        "node:20-bookworm",
        "debian 12.5",
        1,
        "high",
    )
    held = db.get(Finding, image["issue_id"])
    assert held is not None and held.check_id == "code.image.holes" and held.severity == "medium"
    assert c.get(f"/api/issues/{held.id}").json()["code"] == "SF-CLD-911"


def test_a_key_inside_an_image_is_an_issue_and_the_holes_stay_the_images_row(db: Session) -> None:
    c = _admin()
    app_id = _app(c)
    _result(db, app_id, {"scanners": SCANNERS, "setup": SETUP})
    keys = _issue(db, app_id, "code.image.keys", "Dockerfile", "critical")
    held = _issue(db, app_id, "code.image.holes", "Dockerfile")
    box = _overview(c)["containers"]
    assert [i["check_id"] for i in box["issues"]] == ["code.image.keys"]
    # The row's own issue is the one about its holes, whichever was stored first.
    assert box["images"][0]["issue_id"] == held != keys
