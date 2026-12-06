"""Tests for exposed files: own list with content checks, soft-404 handling, Nuclei command
safety flags, result parsing, and a real Nuclei run when the binary is installed.

Uses: worker.jobs.security.exposed, the fake test site. Used by: pytest.
"""

import json
import shutil
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from core.config import get_settings
from core.targets import guarded_client
from tests.helpers import client, setup_admin
from tests.site.server import FakeSite
from worker.jobs.security.exposed import check_candidates
from worker.jobs.security.nuclei import nuclei_command, parse_nuclei, run_nuclei
from worker.main import run_one

TEMPLATES = str(Path(__file__).parent / "nuclei-templates")


def test_bad_app_files_found(allow_local: None, bad_app: FakeSite) -> None:
    with guarded_client() as c:
        out, base = check_candidates(c, bad_app.url)
    paths = {f.location.rsplit(bad_app.url, 1)[1] for f in out}
    assert paths == {"/.env", "/.git/HEAD", "/.git/config"}
    assert base["soft404"] is False
    # The Nginx example is pasted as it reads: single braces.
    assert all("location ~ /\\. { deny all; }" in f.fix for f in out)


def test_good_and_soft404_apps_clean(allow_local: None) -> None:
    for mode in ("good", "soft404"):
        with FakeSite(mode) as app, guarded_client() as c:
            out, base = check_candidates(c, app.url)
        assert out == [], mode
    assert base["soft404"] is True


def test_nuclei_command_is_locked_down(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SECFLASH_DEV_ALLOW_LOCAL", raising=False)
    get_settings.cache_clear()
    cmd = nuclei_command("https://example.com", "/t", "/o")
    joined = " ".join(cmd)
    assert "-lna" in cmd and "-ni" in cmd and "-duc" in cmd
    tags = cmd[cmd.index("-tags") + 1].split(",")
    assert set(tags) == {"exposure", "misconfig", "tech", "ssl", "dns", "takeover"}
    excluded = cmd[cmd.index("-etags") + 1].split(",")
    assert {"intrusive", "dos", "fuzz", "default-login", "brute-force", "cve"} <= set(excluded)
    assert "headless" in joined


def test_parse_nuclei() -> None:
    line = json.dumps(
        {
            "template-id": "git-config",
            "matched-at": "https://x/.git/config",
            "info": {"name": "Git Config", "severity": "medium", "tags": ["exposure"]},
        }
    )
    out = parse_nuclei([line, "not json"])
    assert out[0].check_id == "nuclei.git-config" and out[0].severity == "medium"


def test_parse_nuclei_masks_extracted_secrets() -> None:
    # An exposure template's extracted value can be the leaked key itself: never store it.
    line = json.dumps(
        {
            "template-id": "aws-keys",
            "matched-at": "https://x/.env",
            "info": {"name": "AWS keys", "severity": "high"},
            "extracted-results": ["AKIAIOSFODNN7EXAMPLE"],
        }
    )
    (f,) = parse_nuclei([line])
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(f.evidence)
    assert f.evidence["extracted"] == ["AKIA…MPLE"]


@pytest.mark.skipif(shutil.which("nuclei") is None, reason="nuclei not installed")
def test_real_nuclei_run(
    allow_local: None, bad_app: FakeSite, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NUCLEI_TEMPLATES_DIR", TEMPLATES)
    get_settings.cache_clear()
    out, info = run_nuclei(bad_app.url)
    ids = {f.check_id for f in out}
    assert "nuclei.secflash-test-env" in ids
    assert "nuclei.secflash-test-intrusive" not in ids  # excluded tag never runs


def test_job_through_queue(db: Session, allow_local: None, bad_app: FakeSite) -> None:
    c = client()
    setup_admin(c)
    app = c.post("/api/apps", json={"url": bad_app.url}).json()
    c.post("/api/scans", json={"app_id": app["id"], "kind": "exposed"})
    while run_one(db):
        pass
    ids = {
        i["check_id"] for i in c.get("/api/issues", params={"app_id": app["id"]}).json()["items"]
    }
    assert "exposed.env" in ids and "exposed.git_HEAD" in ids


def test_nuclei_findings_stay_open_when_nuclei_cannot_run(
    db: Session, allow_local: None, bad_app: FakeSite, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.models import App, Finding
    from app.services.findings import record_results
    from core.findings import Category, FindingIn, Severity

    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": bad_app.url}).json()["id"]
    app = db.get(App, app_id)
    old = FindingIn(
        check_id="nuclei.git-config",
        category=Category.security,
        severity=Severity.critical,
        title="git config exposed",
        location=bad_app.url + "/.git/config",
    )
    record_results(db, app, "exposed", [old])
    db.commit()
    monkeypatch.setattr(shutil, "which", lambda name: None)  # nuclei missing
    c.post("/api/scans", json={"app_id": app_id, "kind": "exposed"})
    while run_one(db):
        pass
    f = db.query(Finding).filter_by(app_id=app_id, check_id="nuclei.git-config").one()
    db.refresh(f)
    assert f.status == "open"
