"""Tests for the manual known-exploited check: Nuclei's `kev` tag on the live site. How the tag
lists combine (Nuclei drops a template when any of its tags is excluded, and that wins over -tags),
proof that only this path runs those templates, and the hard limits: a person starts it from the
dashboard, never a schedule, MCP, a deploy hook or a re-check. Faked Nuclei on the fake test site,
a real run where the binary is installed (CI).
Uses: worker.jobs.security (kev_check, nuclei), app.services.scans, tests.mcp_helpers, tests.site.
Used by: pytest.
"""

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.mcptools.scans import SCAN_CHECKS
from app.models import App, Finding, Job, Scan
from app.services import schedule_board, schedules
from app.services.findings import record_results
from app.services.scans import ScanRefused, create_recheck, create_scan, retry_scan
from core.checks import CHECKS, attack_kinds, full_scan_kinds
from core.codes import resolve
from core.config import get_settings
from core.findings import Category, FindingIn, Severity
from core.request_header import ScopedHeader
from tests.helpers import client, setup_admin
from tests.mcp_helpers import _call, _token
from tests.site.server import FakeSite
from worker.jobs.security import kev_check, nuclei
from worker.main import run_one

TEMPLATES = Path(__file__).parent / "nuclei-templates"


def _template_tags() -> dict[str, set[str]]:
    out = {}
    for path in TEMPLATES.glob("*.yaml"):
        text = path.read_text(encoding="utf-8")
        name = re.search(r"^id: (.+)$", text, re.M)
        tags = re.search(r"^  tags: (.+)$", text, re.M)
        assert name and tags, path
        out[name.group(1).strip()] = {t.strip() for t in tags.group(1).split(",")}
    return out


def _would_run(cmd: list[str]) -> set[str]:
    """Which test templates a command selects, by Nuclei's own rule (TagFilter.Match in
    pkg/templates/tag_filter.go, v3.4.10): any tag on -etags refuses the template, before and over
    -tags. There is no -itags here, so nothing lifts a refusal."""
    assert "-itags" not in cmd
    wanted = set(cmd[cmd.index("-tags") + 1].split(","))
    refused = set(cmd[cmd.index("-etags") + 1].split(","))
    return {name for name, tags in _template_tags().items() if not tags & refused and tags & wanted}


def test_rule_15_kev_stays_off_the_allowed_list() -> None:
    assert nuclei.read_tags(nuclei.MANUAL_ALLOWED) == "kev"
    assert "kev" not in nuclei.read_tags(nuclei.ALLOWED).split(",")
    excluded = nuclei.read_tags(nuclei.EXCLUDED).split(",")
    assert "cve" in excluded
    # A template can carry kev without cve, so the kev tag has to stay out of the exposed run's
    # -tags, not only rely on cve being excluded.
    assert "kev" not in nuclei.nuclei_command("https://a.example", "/t", "/o")[6].split(",")


def test_approval_is_written_down() -> None:
    root = Path(__file__).parents[1] / "infra" / "nuclei"
    assert "2026-11-07" in (root / "manual-tags.txt").read_text(encoding="utf-8")
    readme = (root / "README.md").read_text(encoding="utf-8")
    assert "2026-11-07" in readme and "kev" in readme


def test_only_the_manual_command_runs_kev_templates() -> None:
    exposed = _would_run(nuclei.nuclei_command("https://a.example", "/t", "/o"))
    manual = _would_run(nuclei.kev_command("https://a.example", "/t", "/o"))
    takeover = _would_run(nuclei.takeover_command("/l", "/t", "/o"))
    kev_templates = {n for n, tags in _template_tags().items() if "kev" in tags}
    assert kev_templates and not kev_templates & exposed and not kev_templates & takeover
    assert manual == {"secflash-test-kev", "secflash-test-kev-sqli"}
    # kev + intrusive and kev + oast stay out, as dos and the rest do.
    assert "secflash-test-kev-oast" not in manual


def test_manual_command_is_locked_down(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SECFLASH_DEV_ALLOW_LOCAL", raising=False)
    get_settings.cache_clear()
    cmd = nuclei.kev_command("https://a.example", "/t", "/o")
    excluded = set(cmd[cmd.index("-etags") + 1].split(","))
    assert {"intrusive", "dos", "oast", "fuzz", "default-login", "brute-force"} <= excluded
    assert "cve" not in excluded  # or Nuclei would refuse every kev template
    assert cmd[cmd.index("-pt") + 1] == "http"  # other protocols reach ports the guard never saw
    for flag in ("-lna", "-ni", "-fhr", "-duc", "-or", "-ot"):
        assert flag in cmd
    assert cmd[cmd.index("-rl") + 1] == "10"


def test_custom_header_stays_on_the_app(monkeypatch: pytest.MonkeyPatch) -> None:
    header = ScopedHeader("X-Key", "s3cret", "https://a.example")
    assert "X-Key: s3cret" in nuclei.kev_command("https://a.example", "/t", "/o", header)
    assert "-H" not in nuclei.kev_command("https://b.example", "/t", "/o", header)


def test_it_is_attack_style_heavy_and_never_in_a_full_scan() -> None:
    check = CHECKS["kev_check"]
    assert check.attack and check.heavy and not check.in_full_scan
    assert "kev_check" in attack_kinds() and "kev_check" not in full_scan_kinds()


def test_code_says_what_to_do() -> None:
    code = resolve("kev.CVE-2021-1234", "security")
    assert code.code == "SF-SEC-682" and code.sources == ("kev_check",)
    assert code.preset is not None and code.preset.steps and code.owasp == ("A03",)


def _finding(db: Session, app_id: int) -> Finding:
    app = db.get(App, app_id)
    assert app is not None
    item = FindingIn(
        check_id="kev.CVE-2021-1234",
        category=Category.security,
        severity=Severity.critical,
        title="Known-exploited hole",
        location="https://kev.example/",
    )
    record_results(db, app, kev_check.SOURCE, [item])
    db.commit()
    return db.query(Finding).filter_by(check_id="kev.CVE-2021-1234").one()


def test_mcp_can_never_reach_it(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _token("full")
    app_id = c.post("/api/apps", json={"url": "https://kev.example"}).json()["id"]
    assert "kev_check" not in SCAN_CHECKS
    ok, msg = _call(mcp_http, token, "run_scan", app_id=app_id, checks=["kev_check"])
    assert not ok and "Unknown checks" in msg
    finding = _finding(db, app_id)
    ok, msg = _call(mcp_http, token, "run_scan", issue_ids=[finding.id])
    assert not ok and "attack-style" in msg
    db.expire_all()
    assert db.query(Job).filter_by(kind="kev_check").count() == 0


def test_no_automatic_trigger_can_start_it(db: Session) -> None:
    c = client()
    setup_admin(c)
    app = db.get(App, c.post("/api/apps", json={"url": "https://kev.example"}).json()["id"])
    assert app is not None
    for trigger in ("schedule", "mcp", "commit", "deploy"):
        with pytest.raises(ScanRefused, match="attack-style"):
            create_scan(db, app, trigger=trigger, kinds=["kev_check"])
    assert db.query(Job).filter_by(kind="kev_check").count() == 0


def test_every_attack_check_refuses_an_automatic_trigger(db: Session) -> None:
    c = client()
    setup_admin(c)
    app = db.get(App, c.post("/api/apps", json={"url": "https://kev.example"}).json()["id"])
    assert app is not None
    for kind in sorted(attack_kinds()):
        with pytest.raises(ScanRefused, match="attack-style"):
            create_scan(db, app, kind, trigger="schedule")


def test_schedules_page_shows_it_as_manual_only(db: Session) -> None:
    c = client()
    setup_admin(c)
    r = c.put("/api/schedules/kev_check", json={"minutes": 60})
    assert r.status_code == 409 and "manual only" in r.json()["detail"].lower()
    assert "kev_check" not in schedules.TIMERS
    board = schedule_board.board(db)
    assert "kev_check" in {m["kind"] for m in board["manual"]}


def test_a_person_starts_it_as_a_heavy_job(db: Session) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://kev.example"}).json()["id"]
    r = c.post("/api/scans", json={"app_id": app_id, "kinds": ["kev_check"]})
    assert r.status_code == 201, r.text
    job = db.query(Job).filter_by(kind="kev_check").one()
    assert job.heavy is True


def test_a_person_retries_it_but_mcp_cannot(db: Session) -> None:
    from app.services.scans import maybe_close_scan

    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://kev.example"}).json()["id"]
    scan_id = c.post("/api/scans", json={"app_id": app_id, "kinds": ["kev_check"]}).json()["id"]
    db.query(Job).filter_by(scan_id=scan_id).one().status = "failed"
    scan = db.get(Scan, scan_id)
    assert scan is not None
    maybe_close_scan(db, scan)
    db.commit()
    with pytest.raises(ScanRefused, match="attack-style"):
        retry_scan(db, scan, allow_attack=False)
    assert c.post(f"/api/scans/{scan_id}/retry").status_code == 201


def test_no_one_click_recheck(db: Session) -> None:
    # A re-check button has no warning, so a person goes through New report, where it is.
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": "https://kev.example"}).json()["id"]
    finding = _finding(db, app_id)
    r = c.post(f"/api/issues/{finding.id}/recheck")
    assert r.status_code == 400 and "New report" in r.json()["detail"]
    with pytest.raises(ScanRefused, match="New report"):
        create_recheck(db, finding)
    assert db.query(Job).filter_by(kind="kev_check").count() == 0


def _line(template: str = "CVE-2021-1234") -> str:
    return json.dumps(
        {
            "template-id": template,
            "matched-at": "https://kev.example/login",
            "info": {
                "name": "Some Product - RCE",
                "severity": "high",
                "description": "A known hole.",
                "remediation": "Update Some Product.",
                "tags": ["cve", "kev"],
                "classification": {"cve-id": ["cve-2021-1234"]},
            },
            "extracted-results": ["AKIAIOSFODNN7EXAMPLE"],
        }
    )


def test_findings_are_critical_with_their_cve_and_no_secret() -> None:
    (f,) = kev_check.to_findings([_line(), "not json"])
    assert f.check_id == "kev.CVE-2021-1234" and f.severity == Severity.critical
    assert f.location == "https://kev.example/login"
    assert f.evidence["cve"] == ["cve-2021-1234"]
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(f.evidence)


class FakeNuclei:
    def __init__(self, lines: list[str], timeout: bool = False) -> None:
        self.lines, self.timeout = lines, timeout
        self.calls: list[list[str]] = []

    def __call__(self, cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append(cmd)
        Path(cmd[cmd.index("-o") + 1]).write_text("\n".join(self.lines), encoding="utf-8")
        if self.timeout:
            raise subprocess.TimeoutExpired(cmd, kw.get("timeout", 0))
        return subprocess.CompletedProcess(cmd, 0, "", "")


@pytest.fixture
def installed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("NUCLEI_TEMPLATES_DIR", str(tmp_path))
    get_settings.cache_clear()
    monkeypatch.setattr(
        nuclei.shutil, "which", lambda name: "/usr/bin/nuclei" if name == "nuclei" else None
    )


def _start(c: TestClient, site: FakeSite) -> int:
    app_id = int(c.post("/api/apps", json={"url": site.url}).json()["id"])
    assert c.post("/api/scans", json={"app_id": app_id, "kinds": ["kev_check"]}).status_code == 201
    return app_id


def test_job_on_the_test_site_reports_and_passes(
    db: Session,
    allow_local: None,
    bad_app: FakeSite,
    installed: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeNuclei([_line()])
    monkeypatch.setattr(nuclei.subprocess, "run", fake)
    c = client()
    setup_admin(c)
    app_id = _start(c, bad_app)
    while run_one(db):
        pass
    assert fake.calls and fake.calls[0][fake.calls[0].index("-tags") + 1] == "kev"
    assert fake.calls[0][fake.calls[0].index("-u") + 1] == bad_app.url
    db.expire_all()
    found = db.query(Finding).filter_by(app_id=app_id, check_id="kev.CVE-2021-1234").one()
    assert found.source == kev_check.SOURCE and found.status == "open"

    # A clean finished run closes it and says so.
    monkeypatch.setattr(nuclei.subprocess, "run", FakeNuclei([]))
    c.post("/api/scans", json={"app_id": app_id, "kinds": ["kev_check"]})
    while run_one(db):
        pass
    db.expire_all()
    assert db.get(Finding, found.id).status == "fixed"  # type: ignore[union-attr]


def test_a_timed_out_run_keeps_old_findings_open(
    db: Session,
    allow_local: None,
    bad_app: FakeSite,
    installed: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(nuclei.subprocess, "run", FakeNuclei([_line()]))
    c = client()
    setup_admin(c)
    app_id = _start(c, bad_app)
    while run_one(db):
        pass
    fake = FakeNuclei([], timeout=True)
    monkeypatch.setattr(nuclei.subprocess, "run", fake)
    c.post("/api/scans", json={"app_id": app_id, "kinds": ["kev_check"]})
    while run_one(db):
        pass
    db.expire_all()
    assert fake.calls
    assert db.query(Finding).filter_by(app_id=app_id).one().status == "open"


def test_without_nuclei_it_says_so_and_changes_nothing(
    db: Session, allow_local: None, bad_app: FakeSite, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(nuclei.shutil, "which", lambda name: None)
    c = client()
    setup_admin(c)
    _start(c, bad_app)
    while run_one(db):
        pass
    db.expire_all()
    job = db.query(Job).filter_by(kind="kev_check").one()
    assert re.search("not installed", job.last_error or "")
    assert db.query(Finding).filter_by(source=kev_check.SOURCE).count() == 0


@pytest.mark.skipif(shutil.which("nuclei") is None, reason="nuclei not installed")
def test_real_nuclei_on_the_test_site(
    allow_local: None, bad_app: FakeSite, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NUCLEI_TEMPLATES_DIR", str(TEMPLATES))
    get_settings.cache_clear()
    from worker.jobs.security.nuclei import execute, kev_command, run_nuclei

    run = execute(lambda t, o, _: kev_command(bad_app.url, t, o), keep_partial=True)
    ids = {f.check_id for f in kev_check.to_findings(run.lines)}
    assert run.state == "ran" and "kev.secflash-test-kev" in ids
    assert "kev.secflash-test-kev-oast" not in ids
    exposed, _ = run_nuclei(bad_app.url)
    assert not any("kev" in f.check_id for f in exposed)
