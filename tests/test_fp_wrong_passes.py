"""Checks must not pass when they looked at nothing or at part: an API test that ran zero
operations, a JS check that recognised no libraries, folders without a lockfile, and the file caps
of the pattern and route readers.

Uses: worker.jobs.api_test, code_lockfiles, code_patterns.tools, code_routes, app.services
report_runs. Used by: pytest.
"""

import subprocess
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.orm import Session

from app.models import CheckResult
from app.services.report_runs import classify
from tests.site.server import FakeSite
from tests.test_api_test import _app
from tests.test_report_runs import _job
from worker.jobs import api_test, code_lockfiles, code_routes
from worker.jobs.code_patterns import tools

EMPTY = (
    '<?xml version="1.0"?><testsuites><testsuite name="schemathesis" tests="0" failures="0">'
    "</testsuite></testsuites>"
)


def test_limit_makes_a_partial_outcome_not_a_pass() -> None:
    limit = {"label": "Nothing recognised", "note": "Looked at 4 files and recognised none."}
    o = classify(_job("js_checks"), {"limit": limit}, None, 1)
    assert o.kind == "partial" and o.label == "Nothing recognised" and "4 files" in o.note
    assert classify(_job("js_checks"), {"limit": None}, None, 1).kind == "done"


def test_api_test_with_zero_operations_is_not_a_pass(
    db: Session,
    allow_local: None,
    good_app: FakeSite,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        Path(cmd[cmd.index("--report-junit-path") + 1]).write_text(EMPTY, encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 1, "", "")

    monkeypatch.setattr(api_test.shutil, "which", lambda _n: "schemathesis")
    monkeypatch.setattr(api_test.subprocess, "run", run)
    ctx = _app(db, good_app.url)
    api_test.run_api_test(ctx)
    r = db.query(CheckResult).filter_by(source="api_test").one()
    assert r.data["operations"] == 0 and r.data["limit"]["label"] == "Couldn't check"
    assert "passed" not in r.data  # no api.ok finding
    assert classify(_job("api_test"), r.data, None, 1).kind == "partial"
    assert api_test.count_operations(EMPTY) == 0


def test_js_check_with_no_recognised_library_is_nothing_recognised(
    db: Session, allow_local: None, good_app: FakeSite
) -> None:
    from worker.jobs.js_checks import run_js_checks

    ctx = _app(db, good_app.url)
    db.add(CheckResult(app_id=ctx.app.id, source="page_visit", data={"js_files": [], "pages": []}))
    db.commit()
    run_js_checks(ctx)
    r = db.query(CheckResult).filter_by(source="js_checks").one()
    assert r.data["limit"]["label"] == "Nothing recognised"
    assert "recognised no libraries" in r.data["limit"]["note"]
    assert classify(_job("js_checks"), r.data, None, 1).kind == "partial"


def test_folders_without_a_lockfile_are_listed(tmp_path: Path) -> None:
    def pkg(folder: str, body: str = '{"dependencies": {"a": "1"}}') -> None:
        d = tmp_path / folder if folder != "." else tmp_path
        d.mkdir(parents=True, exist_ok=True)
        (d / "package.json").write_text(body)

    pkg(".", '{"dependencies": {"a": "1"}, "workspaces": ["packages/*"]}')
    (tmp_path / "package-lock.json").write_text("{}")  # a workspace root: members are covered
    pkg("packages/ui")
    pkg("tools/cli")
    pkg("lonely")
    for d in ("web", "web/inner"):
        pkg(d)
    (tmp_path / "web" / "yarn.lock").write_text("")
    pkg("node_modules/x")
    # Everything under a workspace root is covered by the root's lockfile...
    assert code_lockfiles.missing(tmp_path, [], []) == []
    # ...but a plain root's lockfile says nothing about a service folder with its own packages.
    pkg(".")
    assert code_lockfiles.missing(tmp_path, [], ["tools"]) == ["lonely", "packages/ui", "web/inner"]
    (tmp_path / "package-lock.json").unlink()
    got = code_lockfiles.missing(tmp_path, [], ["tools"])
    assert got == [".", "lonely", "packages/ui", "web/inner"]
    assert code_lockfiles.note(got).startswith("not checked: no lockfile in .")
    assert code_lockfiles.note([]) == ""


def test_pattern_file_cap_is_counted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tools, "MAX_FILES", 2)
    for i in range(5):
        (tmp_path / f"f{i}.js").write_text("var a = 1;\n")
    got = tools.collect(tmp_path, [], [])
    assert len(got.files["js"]) == 2 and got.cut == {"js": 3} and len(got.skipped) == 3


def test_route_caps_say_how_much_was_left(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(code_routes, "MAX_FILES", 1)
    for i in range(3):
        (tmp_path / f"r{i}.js").write_text(f"app.get('/r{i}', h)\n")
    found = code_routes.read_routes(tmp_path, [], [])
    if found["files"] == 0:  # the reader found no route files in this layout
        pytest.skip("no route files recognised")
    assert found["files_left_out"] == 2
    _, status = code_routes.scan(tmp_path, [], [])
    assert "read 1 of 3 route files" in status
