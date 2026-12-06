"""Tests for the api_test check: Schemathesis JUnit XML -> findings, and where the spec comes
from: a URL, the app's /openapi.json, or a file in the connected repo (downloaded with the token
in a header only, never on schemathesis's command line or in its environment).

Uses: worker.jobs.api_test, respx (GitHub mocked), a faked schemathesis run. Used by: pytest.
"""

import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy.orm import Session

from app.models import App, CheckResult, Job
from app.services.github import API
from core.findings import Severity
from tests.helpers import client, setup_admin
from tests.site.server import FakeSite
from worker.jobs import api_test
from worker.jobs.api_test import parse_schemathesis
from worker.jobs.base import JobContext, JobSkipped

JUNIT = """<?xml version="1.0" encoding="utf-8"?>
<testsuites>
  <testsuite name="schemathesis" tests="2" failures="1" errors="0">
    <testcase classname="schemathesis" name="GET /users/{id}">
      <failure message="Server error: 500 on GET /users/0">Undocumented 500 response</failure>
    </testcase>
    <testcase classname="schemathesis" name="GET /health"></testcase>
  </testsuite>
</testsuites>"""

CLEAN = """<?xml version="1.0" encoding="utf-8"?>
<testsuites><testsuite name="schemathesis" tests="1" failures="0" errors="0">
  <testcase classname="schemathesis" name="GET /health"></testcase>
</testsuite></testsuites>"""


def test_parse_reports_failing_operation() -> None:
    findings = parse_schemathesis(JUNIT)
    assert len(findings) == 1
    f = findings[0]
    assert f.severity is Severity.medium
    assert f.location == "GET /users/{id}"
    assert f.check_id.startswith("api.") and "users" in f.check_id
    assert "500" in f.summary


def test_parse_clean_run_has_no_findings() -> None:
    assert parse_schemathesis(CLEAN) == []


def test_parse_bad_xml_is_an_error() -> None:
    # A broken report must never read as "API testing passed" (that closes every API issue).
    with pytest.raises(ValueError):
        parse_schemathesis("not xml at all")
    with pytest.raises(ValueError):
        parse_schemathesis(JUNIT[: len(JUNIT) // 2])  # cut mid-way


TOKEN = "github_pat_TESTTOKEN123"
SPEC = b"openapi: 3.0.0\ninfo: {title: shop, version: '1'}\npaths: {}\n"


def _app(db: Session, url: str, **fields: Any) -> JobContext:
    c = client()
    setup_admin(c)
    c.put("/api/settings", json={"github_token": TOKEN})
    app = db.get(App, c.post("/api/apps", json={"url": url}).json()["id"])
    assert app is not None
    for k, v in fields.items():
        setattr(app, k, v)
    job = Job(kind="api_test", payload={"app_id": app.id})
    db.add(job)
    db.commit()
    return JobContext(db=db, job=job, app=app, scan=None)


@pytest.fixture
def fake_schemathesis(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Stand in for the schemathesis CLI: record how it was called (and what the spec file held)
    and write a clean JUnit report."""
    seen: dict[str, Any] = {}

    def run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        seen["cmd"], seen["env"] = cmd, kw.get("env") or {}
        spec = Path(cmd[2])
        seen["spec"] = spec.read_bytes() if spec.exists() else None
        report = Path(cmd[cmd.index("--report-junit-path") + 1])
        report.write_text(CLEAN, encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(api_test.shutil, "which", lambda _name: "schemathesis")
    monkeypatch.setattr(api_test.subprocess, "run", run)
    return seen


@respx.mock
def test_spec_comes_from_the_repo_file(
    db: Session, allow_local: None, good_app: FakeSite, fake_schemathesis: dict[str, Any]
) -> None:
    ctx = _app(db, good_app.url, repo="me/shop", openapi_path="/docs/openapi.yaml")
    respx.get(f"{API}/repos/me/shop").mock(
        return_value=httpx.Response(200, json={"full_name": "me/shop", "default_branch": "main"})
    )
    raw = respx.get(f"{API}/repos/me/shop/contents/docs/openapi.yaml", params={"ref": "main"})
    raw.mock(return_value=httpx.Response(200, content=SPEC))
    api_test.run_api_test(ctx)
    assert raw.called
    assert raw.calls[0].request.headers["Authorization"] == f"Bearer {TOKEN}"
    cmd = fake_schemathesis["cmd"]
    assert cmd[2].endswith("openapi.yaml") and fake_schemathesis["spec"] == SPEC
    assert TOKEN not in " ".join(cmd)
    assert TOKEN not in " ".join(str(v) for v in fake_schemathesis["env"].values())
    assert not Path(cmd[2]).exists()  # the temporary folder is gone
    result = db.query(CheckResult).filter_by(source="api_test").one()
    assert result.data["schema"] == "me/shop:docs/openapi.yaml@main"


def test_spec_url_and_default(db: Session) -> None:
    app = App(url="https://shop.example", openapi_path="https://docs.example/openapi.json")
    assert api_test._schema_url(app) == "https://docs.example/openapi.json"
    assert api_test._schema_url(App(url="https://shop.example")) == (
        "https://shop.example/openapi.json"
    )
    assert api_test._schema_url(App(url="https://shop.example", openapi_path="api.yaml")) is None


def test_repo_path_needs_a_repo_and_a_safe_path(
    db: Session, allow_local: None, good_app: FakeSite, fake_schemathesis: dict[str, Any]
) -> None:
    ctx = _app(db, good_app.url, openapi_path="docs/openapi.yaml")
    with pytest.raises(JobSkipped, match="no repo is connected"):
        api_test.run_api_test(ctx)
    ctx.app.repo, ctx.app.repo_branch, ctx.app.openapi_path = "me/shop", "main", "../secrets.yaml"
    with pytest.raises(JobSkipped, match="isn't a file path"):
        api_test.run_api_test(ctx)
    assert "cmd" not in fake_schemathesis  # schemathesis never ran
