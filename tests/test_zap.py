"""Tests for the ZAP wrapper: reading a real ZAP report into findings (HTML stripped, risk mapped,
false positives dropped, low-confidence guesses marked possible), the Automation Framework plan
for baseline vs full, the login method taken from the test account's type, ZAP held to the app's
own hosts, and that the job skips cleanly when ZAP is not set up.

Uses: worker.jobs.zap, worker.jobs.guard_proxy, a real ZAP report fixture. Used by: pytest.
"""

import json
import re
from pathlib import Path

from sqlalchemy.orm import Session

from app.models import Job
from tests.helpers import client, setup_admin
from tests.site.server import FakeSite
from worker.jobs import zap
from worker.jobs.guard_proxy import HostGuard
from worker.main import run_one

REPORT = json.loads((Path(__file__).parent / "fixtures" / "zap" / "report.json").read_text())


def test_parse_report_into_findings() -> None:
    findings = zap.parse_zap_report(REPORT)
    assert len(findings) == 7
    ids = {f.check_id for f in findings}
    assert "zap.10038" in ids  # Content Security Policy not set
    csp = next(f for f in findings if f.check_id == "zap.10038")
    assert csp.severity == "medium"  # ZAP riskcode 2
    assert csp.category == "security"
    assert "<p>" not in csp.summary and csp.summary  # HTML stripped, text kept
    assert csp.location.startswith("https://shop.example")
    assert csp.evidence["plugin_id"] == "10038"
    # A low-risk alert maps to info.
    cookie = next(f for f in findings if "HttpOnly" in f.title)
    assert cookie.severity == "info"


def test_plan_baseline_vs_full() -> None:
    base = zap.build_plan(
        "https://shop.example",
        "shop.example",
        mode="baseline",
        proxy_host="worker",
        proxy_port=5555,
        report_path="/zap/wrk/r.json",
    )
    kinds = [j["type"] for j in base["jobs"]]
    assert "spider" in kinds and "passiveScan-wait" in kinds and "report" in kinds
    assert "activeScan" not in kinds  # baseline never attacks
    assert base["env"]["proxy"] == {"hostname": "worker", "port": 5555}

    full = zap.build_plan(
        "https://shop.example",
        "shop.example",
        mode="full",
        proxy_host="worker",
        proxy_port=5555,
        report_path="/zap/wrk/r.json",
        ajax=True,
        openapi="openapi.yaml",
        test_login_url="https://shop.example/login",
        test_login_user="t",
        test_login_pass="p",
    )
    fkinds = [j["type"] for j in full["jobs"]]
    assert "activeScan" in fkinds  # full attacks
    assert "spiderAjax" in fkinds and "openapi" in fkinds
    ctx = full["env"]["contexts"][0]
    assert ctx["users"][0]["credentials"]["username"] == "t"


def test_plan_applies_scan_scope() -> None:
    plan = zap.build_plan(
        "https://shop.example",
        "shop.example",
        mode="baseline",
        proxy_host="worker",
        proxy_port=5555,
        report_path="/zap/wrk/r.json",
        include=["/shop/*"],
        exclude=["/admin", "/logout"],
    )
    ctx = plan["env"]["contexts"][0]
    # the include glob replaced the catch-all include path
    assert ctx["includePaths"] == [r"https://shop\.example/shop/.*"]
    # "/admin" excludes /admin and its subpaths, but not /administrator
    admin_rx = next(p for p in ctx["excludePaths"] if "admin" in p)
    assert re.fullmatch(admin_rx, "https://shop.example/admin")
    assert re.fullmatch(admin_rx, "https://shop.example/admin/users")
    assert not re.fullmatch(admin_rx, "https://shop.example/administrator")


def test_job_skips_when_zap_not_configured(
    db: Session, allow_local: None, bad_app: FakeSite
) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": bad_app.url}).json()["id"]
    c.post("/api/scans", json={"app_id": app_id, "kinds": ["zap_baseline"]})
    while run_one(db):
        pass
    job = db.query(Job).filter_by(kind="zap_baseline").one()
    assert job.status == "failed" and "ZAP" in (job.last_error or "")  # JobSkipped: not configured


def test_attack_checks_open_to_any_app(db: Session, allow_local: None, bad_app: FakeSite) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": bad_app.url}).json()["id"]
    # Attack-style checks are accepted for any app (no ownership gate); ZAP/locust just aren't
    # set up in the test, so the job fails later, not at create time.
    for kind in ("zap_baseline", "zap_full", "load_test"):
        r = c.post("/api/scans", json={"app_id": app_id, "kinds": [kind]})
        assert r.status_code == 201, (kind, r.json())


def test_login_method_follows_the_login_type() -> None:
    def plan(kind: str, url: str = "https://shop.example/api/session") -> dict:
        return zap.build_plan(
            "https://shop.example",
            "shop.example",
            mode="full",
            proxy_host="worker",
            proxy_port=5555,
            report_path="/zap/wrk/r.json",
            test_login_url=url,
            test_login_user="X-Api-Key",
            test_login_pass="tok",
            test_login_type=kind,
        )

    # The URL no longer decides: a JSON login at /login is JSON, a form at /json-login a form.
    json_ctx = plan("json", "https://shop.example/login")["env"]["contexts"][0]
    assert json_ctx["authentication"]["method"] == "json"
    form_ctx = plan("form", "https://shop.example/json-login")["env"]["contexts"][0]
    assert form_ctx["authentication"]["method"] == "form"
    # A header token is sent as that header, only to the app's own URLs.
    header = plan("header")
    assert "authentication" not in header["env"]["contexts"][0]
    rule = header["jobs"][0]["rules"][0]
    assert header["jobs"][0]["type"] == "replacer"
    assert rule["matchString"] == "X-Api-Key" and rule["replacementString"] == "tok"
    assert re.fullmatch(rule["url"], "https://shop.example/api/orders")
    assert not re.fullmatch(rule["url"], "https://shop.example.evil.test/")


def test_zap_reaches_only_the_apps_hosts() -> None:
    hosts = zap.scan_hosts("Shop.Example", "https://auth.shop.example/login", "openapi.yaml", None)
    assert hosts == {"shop.example", "auth.shop.example"}
    guard = HostGuard([], only_hosts={"93.184.215.14"})
    assert guard.allows("http://93.184.215.14/")
    assert not guard.allows("http://1.1.1.1/")
    assert guard.blocked == ["http://1.1.1.1/"]


def test_confidence_drops_false_positives_and_marks_guesses_possible() -> None:
    def alert(pid: str, risk: str, confidence: str) -> dict[str, object]:
        return {
            "pluginid": pid,
            "name": f"rule {pid}",
            "riskcode": risk,
            "confidence": confidence,
            "desc": "<p>What it is.</p>",
            "instances": [{"uri": "https://shop.example/", "method": "GET"}],
        }

    report = {
        "site": [
            {
                "@name": "https://shop.example",
                "alerts": [
                    alert("1", "3", "0"),  # ZAP marked it a false positive
                    alert("2", "3", "1"),  # high risk, low confidence: a guess
                    alert("3", "3", "3"),  # high risk, high confidence
                    alert("4", "2", "2"),
                ],
            }
        ]
    }
    by_id = {f.check_id: f for f in zap.parse_zap_report(report)}
    assert set(by_id) == {"zap.2", "zap.3", "zap.4"}
    guess = by_id["zap.2"]
    assert guess.severity == "info" and guess.evidence["possible"] is True
    assert guess.summary.startswith("Possible issue") and "What it is." in guess.summary
    assert by_id["zap.3"].severity == "critical" and "possible" not in by_id["zap.3"].evidence
    assert by_id["zap.4"].severity == "medium" and by_id["zap.4"].summary == "What it is."
