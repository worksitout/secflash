"""Tests for dependency risk in the code scan: KEV holes as their own finding (SF-SEC-712) and
EPSS on every dependency finding, malware advisories (SF-SEC-713), copyleft licences (SF-SEC-714
strong, SF-SEC-715 weak) from trivy and npm lockfiles, the SBOM (stored per app, downloaded, gone
with the app, counted in MCP get_app), old issues kept open when data or a tool is missing, and the
report ordering by EPSS. Scanner output comes from fixtures; no network.

Uses: worker.jobs (code_scan, code_deps, code_licenses), app.services.sbom, respx, git.
Used by: pytest.
"""

import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy.orm import Session

from app.models import App, AppSbom, CheckResult, Finding, InventoryItem
from app.services import sbom
from app.services.github import API
from core.findings import Category, FindingIn, Severity
from tests.helpers import client, setup_admin
from tests.test_exploit_data import NOW, _code, install
from tests.test_reports import _app, _f, _scan
from worker.jobs import code_deps, code_github, code_licenses, code_scan
from worker.jobs.security import exploit_data
from worker.main import run_one

FIX = Path(__file__).parent / "fixtures" / "code_scan"
REPO = "me/shop"


def _json(name: str) -> dict[str, Any]:
    return json.loads((FIX / name).read_text())


# --- OSV: KEV, EPSS, malware ------------------------------------------------------------------


def test_kev_hole_is_its_own_finding_and_epss_is_in_the_evidence() -> None:
    install()
    report = _json("osv.json")
    intel = exploit_data.load(code_deps.osv_cves(report), now=NOW)
    out = {f.check_id: f for f in code_deps.osv_findings(report, REPO, "/repo", intel)}
    assert set(out) == {"code.dependency", "code.exploited"}
    dep, kev = out["code.dependency"], out["code.exploited"]
    # CVE-2021-23337 has the highest EPSS of lodash's CVEs in the fixture.
    assert dep.evidence["epss_percent"] == 4.57 and dep.evidence["epss_cve"] == "CVE-2021-23337"
    assert "exploit_data" not in dep.evidence  # both files there and current
    assert kev.severity == "critical" and kev.location == dep.location
    assert kev.title == "lodash 4.17.15: attackers are using CVE-2021-23337"
    assert kev.evidence["kev_added"] == "2026-09-01" and kev.evidence["kev_due"] == "2026-09-22"
    assert "4.18.0" in kev.fix and "due date" in kev.fix
    assert _code(kev.check_id) == "SF-SEC-712"
    assert not code_deps.exploited_passed(intel, list(out.values()))


def test_without_kev_data_nothing_is_claimed() -> None:
    report = _json("osv.json")
    intel = exploit_data.load(code_deps.osv_cves(report), now=NOW)
    out = code_deps.osv_findings(report, REPO, "/repo", intel)
    assert [f.check_id for f in out] == ["code.dependency"]
    assert "not downloaded yet" in out[0].evidence["exploit_data"]
    assert code_deps.exploited_passed(intel, out) == []  # no list, no "passed"


def test_malware_is_not_an_ordinary_hole() -> None:
    (f,) = code_deps.osv_findings(_json("osv_malicious.json"), REPO, "/repo")
    assert f.check_id == "code.malicious" and f.severity == "critical"
    assert _code(f.check_id) == "SF-SEC-713"
    assert f.location == "me/shop/web/package-lock.json#npm:crossenv"
    assert f.evidence["ids"] == ["MAL-2022-1"] and f.evidence["lockfile"] == "web/package-lock.json"
    assert "Remove crossenv" in f.fix and "rotate every secret" in f.fix
    assert "lockfile history" in f.fix


# --- licences ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("expr", "kind"),
    [
        ("GPL-3.0-only", "strong"),
        ("AGPL-3.0-or-later", "strong"),
        ("SSPL-1.0", "strong"),
        ("LGPL-2.1", "weak"),
        ("MPL-2.0", "weak"),
        ("GPL-2.0-only WITH Classpath-exception-2.0", "weak"),
        ("MIT", None),
        ("Apache-2.0", None),
        ("MIT OR GPL-2.0", None),  # you may pick MIT
        ("(LGPL-2.1 OR GPL-3.0)", "weak"),
        ("MIT AND GPL-3.0", "strong"),  # both apply
        ("UNKNOWN", None),
    ],
)
def test_classify(expr: str, kind: str | None) -> None:
    assert code_licenses.classify(expr) == kind


def test_a_composer_packages_licences_are_a_choice_and_other_lists_are_not() -> None:
    def rows(target: str, package: str, *names: str) -> dict[str, object]:
        licences = [{"PkgName": package, "FilePath": "", "Name": n} for n in names]
        return {"Target": target, "Class": "license", "Licenses": licences}

    report = {
        "Results": [
            rows("composer.lock", "acme/choice", "BSD-3-Clause", "GPL-2.0-only", "GPL-3.0-only"),
            rows("composer.lock", "acme/gpl", "GPL-2.0-only", "GPL-3.0-only", "GPL-2.0-only"),
            rows("api/composer.lock", "acme/choice", "GPL-3.0-only"),
            rows("package-lock.json", "both-apply", "MIT", "GPL-3.0-only"),
        ]
    }
    entries = code_licenses.trivy_entries(report)
    got = {(e["file"], e["package"]): e["license"] for e in entries}
    assert got[("composer.lock", "acme/choice")] == "BSD-3-Clause OR GPL-2.0-only OR GPL-3.0-only"
    assert got[("composer.lock", "acme/gpl")] == "GPL-2.0-only OR GPL-3.0-only"
    assert len(entries) == 5  # the npm package keeps a row per licence
    found = code_licenses.license_findings(entries, REPO, [], [])
    by_licence = {f.evidence["license"]: f.evidence["packages"] for f in found}
    # BSD is one of the choices: no finding for it. Only GPL to pick from: still strong copyleft.
    assert by_licence == {
        "GPL-2.0-only OR GPL-3.0-only": ["acme/gpl (composer.lock)"],
        "GPL-3.0-only": ["acme/choice (api/composer.lock)", "both-apply (package-lock.json)"],
    }
    assert {f.check_id for f in found} == {"code.license.strong"}


def test_trivy_licences_skip_loose_files_and_respect_scope() -> None:
    entries = code_licenses.trivy_entries(_json("trivy_license.json"))
    assert {e["package"] for e in entries} == {
        "acme/pdf",
        "acme/http",
        "acme/fonts",
        "agpl-thing",
        "dual-lib",
    }  # the repo's own LICENSE file is not a dependency
    out = {f.location: f for f in code_licenses.license_findings(entries, REPO, [], ["vendor"])}
    assert set(out) == {"me/shop#license:GPL-3.0-only", "me/shop#license:MPL-2.0"}
    gpl = out["me/shop#license:GPL-3.0-only"]
    assert gpl.check_id == "code.license.strong" and gpl.severity == "medium"
    assert gpl.evidence["packages"] == ["acme/pdf (composer.lock)"]
    assert "not legal advice" in gpl.summary
    mpl = out["me/shop#license:MPL-2.0"]
    assert mpl.check_id == "code.license.weak" and mpl.severity == "info"
    assert _code(gpl.check_id) == "SF-SEC-714"
    assert _code(mpl.check_id) == "SF-SEC-715"
    every = code_licenses.license_findings(entries, REPO, [], [])
    assert "me/shop#license:AGPL-3.0-or-later" in {f.location for f in every}
    assert all(f.severity != "critical" for f in every)


def _lock(packages: dict[str, dict[str, Any]]) -> str:
    root = {"": {"name": "shop", "version": "1.0.0", "license": "GPL-3.0"}}  # the app itself
    return json.dumps({"name": "shop", "lockfileVersion": 3, "packages": {**root, **packages}})


def test_npm_lockfile_licences(tmp_path: Path) -> None:
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "package-lock.json").write_text(
        _lock(
            {
                "node_modules/lodash": {"version": "4.17.15", "license": "MIT"},
                "node_modules/@acme/ui": {"version": "2.0.0", "license": "LGPL-3.0-or-later"},
                "node_modules/gpl-chart": {"version": "1.0.0", "license": "GPL-2.0"},
                "packages/own": {"version": "0.1.0", "license": "GPL-3.0", "link": True},
            }
        )
    )
    nested = tmp_path / "node_modules" / "x"
    nested.mkdir(parents=True)
    (nested / "package-lock.json").write_text(_lock({"node_modules/y": {"license": "GPL-3.0"}}))
    entries = code_licenses.npm_entries(tmp_path)
    assert {(e["package"], e["file"]) for e in entries} == {
        ("lodash", "web/package-lock.json"),
        ("@acme/ui", "web/package-lock.json"),
        ("gpl-chart", "web/package-lock.json"),
    }  # not the app itself, not its own workspace package, nothing under node_modules
    out = {f.check_id: f for f in code_licenses.license_findings(entries, REPO, [], [])}
    assert out["code.license.strong"].title == "1 dependency under GPL-2.0"
    assert out["code.license.weak"].evidence["packages"] == [
        "@acme/ui 2.0.0 (web/package-lock.json)"
    ]
    assert code_licenses.passed_items(list(out.values())) == []


# --- SBOM -------------------------------------------------------------------------------------


def test_sbom_names_the_repo_and_fills_npm_licences() -> None:
    npm = [
        {"file": "package-lock.json", "package": "lodash", "version": "4.17.15", "license": "MIT"},
        {"file": "package-lock.json", "package": "@acme/ui", "version": "2.0.0", "license": "ISC"},
    ]
    raw = (FIX / "trivy_sbom.json").read_text()
    doc = code_licenses.sbom_doc(raw, REPO, "/repo", npm)
    assert doc["metadata"]["component"]["name"] == REPO
    assert "/repo/" not in json.dumps(doc)  # no clone folder paths in the file
    libs = {c["name"]: c for c in doc["components"] if c["type"] == "library"}
    assert libs["lodash"]["licenses"] == [{"license": {"name": "MIT"}}]
    assert libs["ui"]["licenses"] == [{"license": {"name": "ISC"}}]  # scoped: group + name
    assert libs["acme/pdf"]["licenses"] == [{"license": {"id": "GPL-3.0-only"}}]  # trivy's own
    assert code_licenses.sbom_counts(doc) == (3, 3)
    with pytest.raises(ValueError):
        code_licenses.sbom_doc('{"spdxVersion": "SPDX-2.3"}', REPO, "/repo", [])


# --- the job ----------------------------------------------------------------------------------


def _git(*args: str, cwd: Path) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)  # noqa: S603, S607


def _fake_run(tools: set[str]) -> Any:
    """code_scan.run_tool answering from the fixtures; tools not in `tools` are "not installed"."""

    def run(cmd: list[str], ok_codes: tuple[int, ...] = (0, 1)) -> str | None:
        root = cmd[-1]
        if cmd[0] == "osv-scanner" and "osv" in tools:
            report = _json("osv.json")
            report["results"][0]["source"]["path"] = os.path.join(root, "package-lock.json")
            return json.dumps(report)
        if cmd[:2] == ["trivy", "config"] and "trivy" in tools:
            return (FIX / "trivy.json").read_text()
        if cmd[:2] == ["trivy", "fs"] and "trivy" in tools:
            assert "--offline-scan" in cmd and "--skip-db-update" in cmd
            name = "trivy_sbom.json" if "cyclonedx" in cmd else "trivy_license.json"
            return (FIX / name).read_text()
        return None

    return run


@pytest.fixture
def shop(db: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Any, int]:
    """A logged-in admin and an app linked to a local repo with an npm lockfile."""
    if shutil.which("git") is None:
        pytest.skip("git not installed")
    origin = tmp_path / "origin"
    origin.mkdir()
    _git("init", "-q", "-b", "main", cwd=origin)
    _git("config", "user.email", "dev@example.com", cwd=origin)
    _git("config", "user.name", "Dev", cwd=origin)
    (origin / "package-lock.json").write_text(
        _lock(
            {
                "node_modules/lodash": {"version": "4.17.15", "license": "MIT"},
                "node_modules/gpl-chart": {"version": "1.0.0", "license": "GPL-2.0"},
            }
        )
    )
    _git("add", "-A", cwd=origin)
    _git("commit", "-qm", "first", cwd=origin)
    monkeypatch.setattr(code_github, "clone_url", lambda name: str(origin))
    c = client()
    setup_admin(c)
    c.put("/api/settings", json={"github_token": "github_pat_TEST"})
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    with respx.mock:
        _github()
        assert c.patch(f"/api/apps/{app_id}", json={"repo": REPO}).status_code == 200
    return c, app_id


def _github() -> None:
    respx.get(f"{API}/repos/{REPO}").mock(
        return_value=httpx.Response(
            200, json={"full_name": REPO, "default_branch": "main", "size": 10}
        )
    )
    respx.get(f"{API}/repos/{REPO}/branches/main").mock(
        return_value=httpx.Response(200, json={"name": "main"})
    )


def _code_scan(c: Any, db: Session, app_id: int) -> CheckResult:
    _github()
    c.post("/api/scans", json={"app_id": app_id, "kinds": ["code_scan"]})
    while run_one(db):
        pass
    db.expire_all()
    result = (
        db.query(CheckResult)
        .filter_by(app_id=app_id, source="code_scan")
        .order_by(CheckResult.id.desc())
        .first()
    )
    assert result is not None
    return result


def _old(db: Session, app_id: int, check_id: str, location: str) -> Finding:
    app = db.get(App, app_id)
    assert app is not None
    f = Finding(
        app_id=app_id,
        fingerprint=f"old-{check_id}",
        source="code_scan",
        check_id=check_id,
        category="code",
        severity="critical",
        title="old",
        location=location,
        first_seen=app.created_at,
        last_seen=app.created_at,
        status="open",
    )
    db.add(f)
    db.commit()
    return f


@respx.mock
def test_job_with_every_tool(
    db: Session, shop: tuple[Any, int], monkeypatch: pytest.MonkeyPatch
) -> None:
    c, app_id = shop
    install(now=time.time())
    monkeypatch.setattr(code_scan, "run_tool", _fake_run({"osv", "trivy"}))
    gone = _old(db, app_id, "code.exploited", f"{REPO}/package-lock.json#npm:left-pad")
    result = _code_scan(c, db, app_id)
    found = {f.check_id: f for f in db.query(Finding).filter_by(app_id=app_id, status="open")}
    assert {"code.dependency", "code.exploited", "code.license.strong", "code.license.weak"} <= set(
        found
    )
    assert found["code.dependency"].evidence["epss_percent"] == 4.57
    assert db.get(Finding, gone.id).status == "fixed"  # type: ignore[union-attr]
    strong = [f for f in db.query(Finding).filter_by(app_id=app_id, check_id="code.license.strong")]
    # npm's GPL-2.0 package and trivy's composer GPL package; trivy's vendor/ ones are out of
    # the default repo scope.
    assert {f.location for f in strong} == {
        f"{REPO}#license:GPL-2.0",
        f"{REPO}#license:GPL-3.0-only",
    }
    assert result.data["scanners"]["trivy licences"] == "ran: 5 package licences"
    assert result.data["exploit_data"]["kev"]["status"] == "ok"
    assert result.data["sbom"] == {
        "packages": 3,
        "licenses": 2,
        "stored": True,
        "no_licence": {"npm": 1},  # in the SBOM, in no lockfile licence list, no registry answer
        "registry_licences": 0,
    }
    items = db.query(InventoryItem).filter_by(source_type="app_sbom", source_id=app_id).all()
    assert items and all(i.ecosystem and i.name for i in items)  # the scan fed the inventory
    passed = {p["check_id"] for p in result.data.get("passed", [])}
    assert "code.malicious" not in passed  # static passed text; only ok items are listed here
    assert not {"code.exploited", "code.license.strong", "code.license.weak"} & passed
    # The SBOM: one per app, downloadable by any logged-in user, counted in MCP get_app.
    r = c.get(f"/api/apps/{app_id}/sbom")
    assert r.status_code == 200 and r.headers["content-type"] == "application/vnd.cyclonedx+json"
    assert 'attachment; filename="me-shop-' in r.headers["content-disposition"]
    assert r.json()["metadata"]["component"]["name"] == REPO
    app = db.get(App, app_id)
    assert app is not None
    info = sbom.info(db, app)
    assert info is not None and info["packages"] == 3 and info["download"].endswith("/sbom")
    # A changed repo's old list is never served.
    linked = app.repo
    app.repo = "me/other"
    db.commit()
    assert c.get(f"/api/apps/{app_id}/sbom").status_code == 404
    assert sbom.info(db, app) is None
    app.repo = linked
    db.commit()
    _code_scan(c, db, app_id)
    assert db.query(AppSbom).filter_by(app_id=app_id).count() == 1  # newest only
    assert client().get(f"/api/apps/{app_id}/sbom").status_code == 401  # not logged in
    assert c.delete(f"/api/apps/{app_id}").status_code == 204
    db.expire_all()
    assert db.query(AppSbom).count() == 0  # gone with the app


@respx.mock
def test_missing_data_or_tools_keep_old_issues_open(
    db: Session, shop: tuple[Any, int], monkeypatch: pytest.MonkeyPatch
) -> None:
    c, app_id = shop
    monkeypatch.setattr(code_scan, "run_tool", _fake_run({"osv"}))  # no trivy, no KEV/EPSS files
    kev = _old(db, app_id, "code.exploited", f"{REPO}/package-lock.json#npm:left-pad")
    lic = _old(db, app_id, "code.license.strong", f"{REPO}#license:AGPL-3.0")
    result = _code_scan(c, db, app_id)
    assert db.get(Finding, kev.id).status == "open"  # type: ignore[union-attr]
    assert db.get(Finding, lic.id).status == "open"  # type: ignore[union-attr]
    dep = db.query(Finding).filter_by(app_id=app_id, check_id="code.dependency").one()
    assert "not downloaded yet" in dep.evidence["exploit_data"]
    assert result.data["scanners"]["trivy licences"] == "not installed"
    assert result.data["scanners"]["trivy sbom"] == "not installed"
    assert result.data["sbom"] is None
    passed = {p["check_id"] for p in result.data.get("passed", [])}
    assert not {"code.exploited", "code.license.strong", "code.license.weak"} & passed
    # npm's lockfile is read without trivy: its GPL package is still found.
    assert db.query(Finding).filter_by(location=f"{REPO}#license:GPL-2.0").count() == 1
    assert c.get(f"/api/apps/{app_id}/sbom").status_code == 404


# --- the report -------------------------------------------------------------------------------


def _dep(name: str, sev: Severity, epss: float | None) -> FindingIn:
    ev: dict[str, Any] = {"package": name, "lockfile": "package-lock.json"}
    if epss is not None:
        ev["epss_percent"] = epss
    return FindingIn(
        check_id="code.dependency",
        category=Category.code,
        severity=sev,
        title=name,
        location=f"{REPO}/package-lock.json#npm:{name}",
        evidence=ev,
    )


def test_report_sorts_by_epss_when_severity_ties(db: Session) -> None:
    app, c = _app(db)
    app.repo = REPO
    db.commit()
    scan = _scan(
        db,
        app,
        {
            "code_scan": [
                _dep("low-chance", Severity.critical, 0.2),
                _dep("no-score", Severity.critical, None),
                _dep("high-chance", Severity.critical, 61.0),
                _dep("medium-one", Severity.medium, 99.0),
            ],
            "js_checks": [
                _f("libs.a", Severity.medium, epss_percent=1.0),
                _f("libs.b", Severity.medium, epss_percent=30.0),
            ],
        },
        data={
            "code_scan": {
                "sbom": {"packages": 12, "licenses": 4, "stored": True, "no_licence": {"PyPI": 3}}
            }
        },
    )
    report = c.get(f"/api/reports/{scan.id}").json()
    sec = next(g for g in report["groups"] if g["key"] == "security")
    code = next(s for s in sec["subgroups"] if s["number"] == 700)
    (row,) = code["rows"]
    assert [loc.rsplit(":", 1)[1] for loc in row["locations"]] == [
        "high-chance",
        "low-chance",
        "no-score",
        "medium-one",
    ]
    assert row["title"] == "high-chance"  # the lead is the likeliest attack
    assert code["sbom"] == {
        "packages": 12,
        "licenses": 4,
        "no_licence": {"PyPI": 3},  # shown next to the counts as "licence not known for 3"
        "href": f"/api/apps/{app.id}/sbom",
    }
    scripts = next(s for s in sec["subgroups"] if s["number"] == 400)
    assert [r["check_id"] for r in scripts["rows"]] == ["libs.b", "libs.a"]
    assert all(s.get("sbom") is None for s in sec["subgroups"] if s["number"] != 700)
