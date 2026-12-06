"""Tests for the JS checks: gitleaks rule loading and regex translation, key masking and
public-by-design labels, retire.js detection and version matching, and the full run on
the fake test site (fake AWS and Stripe keys, jQuery 1.12.4).

Uses: worker.jobs.security.gitleaks, .retire, worker.jobs.js_checks. Used by: pytest.
"""

import re

from sqlalchemy.orm import Session

from app.models import InventoryItem
from tests.helpers import client, setup_admin
from tests.site.server import FakeSite
from worker.jobs.security.gitleaks import go_to_python_regex, load_rules, scan_text
from worker.jobs.security.retire import detect, version_lt, vulnerabilities
from worker.main import run_one


def test_rules_load() -> None:
    rules, _, _ = load_rules()
    assert len(rules) > 180  # nearly all of gitleaks' content rules compile


def test_regex_translation() -> None:
    p = go_to_python_regex(r"\b(LTAI(?i)[a-z0-9]{20})(?:[\x60'\"\s;]|$)")
    assert re.search(p, "x LTAIABCDEFGHIJ0123456789 ") is not None
    assert go_to_python_regex(r"a(?:b|\z)") == r"a(?:b|\Z)"


def test_scan_text_masks_and_labels() -> None:
    js = 'var a="sk_test_51FakeSecretForTestingOnlyAbCdEf0123456789"; k="AKIAQ3EXAMPLEFAKE7XY";'
    hits = scan_text(js)
    rules = {h["rule"] for h in hits}
    assert "stripe-access-token" in rules and "aws-access-token" in rules
    for h in hits:
        assert "FakeSecret" not in h["masked"] and len(h["masked"]) <= 10


def test_versions() -> None:
    assert version_lt("1.12.4", "3.5.0")
    assert not version_lt("3.5.0", "3.5.0")
    assert version_lt("1.0.0-rc1", "1.0.0")
    assert version_lt("1.9", "1.9.1")
    assert not version_lt("1.10.0", "1.9.9")


def test_retire_detects_jquery() -> None:
    found = detect("https://x/jquery-1.12.4.min.js", "/*! jQuery v1.12.4 */")
    assert ("jquery", "1.12.4") in found
    assert len(vulnerabilities("jquery", "1.12.4")) >= 2
    assert vulnerabilities("jquery", "3.7.1") == []


def test_full_run(db: Session, allow_local: None, bad_app: FakeSite) -> None:
    c = client()
    setup_admin(c)
    app = c.post("/api/apps", json={"url": bad_app.url}).json()
    c.post("/api/scans", json={"app_id": app["id"], "kind": "page_visit"})
    while run_one(db):
        pass
    items = c.get("/api/issues", params={"app_id": app["id"]}).json()["items"]
    ids = {i["check_id"] for i in items}
    assert "libs.jquery" in ids
    assert "keys.aws-access-token" in ids
    rows = db.query(InventoryItem).filter_by(source_type="app_frontend").all()
    assert {r.name for r in rows} >= {"jquery"} and rows[0].source_id == app["id"]
    stripe = [i for i in items if i["check_id"] == "keys.stripe-access-token"]
    assert stripe and all("FakeSecret" not in str(i) for i in stripe)
    # Re-check of a key finding runs the page visit again (which queues the JS checks).
    key = next(i for i in items if i["check_id"] == "keys.aws-access-token")
    scan = c.post(f"/api/issues/{key['id']}/recheck").json()
    while run_one(db):
        pass
    assert c.get(f"/api/scans/{scan['id']}").json()["status"] == "done"
