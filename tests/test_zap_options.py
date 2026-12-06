"""Tests for the per-scan ZAP options: cleaning (unknown values fall back to the defaults, numbers
stay in bounds, a passive run drops the attack-only options), each option's place in the ZAP plan
(speed, tech stack, what to test for, report sensitivity, GraphQL import), the API checking them
when a scan is queued, the GraphQL endpoint app setting, the deny-list of a logged-in scan, and a
run against the fake test site.

Uses: core.zap_options, worker.jobs.zap, tests.site.server, tests.conftest (fake_zap).
Used by: pytest.
"""

import json
import re
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.orm import Session

from app.models import App, Finding, Job
from app.services.findings import record_results
from core import zap_options
from core.findings import Category, FindingIn, Severity
from tests.helpers import client, setup_admin
from tests.site.server import FakeSite
from worker.jobs import zap
from worker.main import run_one

REPORT = json.loads((Path(__file__).parent / "fixtures" / "zap" / "report.json").read_text())


def _plan(mode: str = "full", **kw: Any) -> dict[str, Any]:
    return zap.build_plan(
        "https://shop.example",
        "shop.example",
        mode=mode,
        proxy_host="worker",
        proxy_port=5555,
        report_path="/zap/wrk/r.json",
        **kw,
    )


def _job(plan: dict[str, Any], kind: str) -> dict[str, Any]:
    return next(j for j in plan["jobs"] if j["type"] == kind)


def test_normalize_defaults_and_bounds() -> None:
    full = zap_options.normalize(None, "full")
    assert full == {
        "max_minutes": 10,
        "ajax": False,
        "speed": "gentle",
        "tech": None,
        "sensitivity": "normal",
        "strength": "medium",
        "tests": None,
        "logged_in": False,
        "import_api": False,
        "import_graphql": False,
    }
    bad = zap_options.normalize(
        {
            "max_minutes": 999,
            "ajax": "yes",  # only a real true counts
            "speed": "ludicrous",
            "tech": ["php", "cobol", "mysql"],
            "sensitivity": "paranoid",
            "strength": "insane",  # never offered: hammering a live site
            "tests": "all",
            "import_graphql": 1,
        },
        "full",
    )
    assert bad["max_minutes"] == 20 and bad["ajax"] is False
    assert bad["speed"] == "gentle" and bad["sensitivity"] == "normal"
    assert bad["strength"] == "medium" and bad["tests"] is None
    assert bad["tech"] == ["php", "mysql"]  # unknown ids dropped
    assert bad["import_graphql"] is False
    assert zap_options.normalize({"max_minutes": -5}, "full")["max_minutes"] == 2
    assert zap_options.normalize({"max_minutes": True}, "full")["max_minutes"] == 10
    # Ticking every technology, or none, is the same as "all".
    assert zap_options.normalize({"tech": list(zap_options.TECH)}, "full")["tech"] is None
    assert zap_options.normalize({"tech": []}, "full")["tech"] is None


def test_passive_run_drops_attack_only_options() -> None:
    base = zap_options.normalize(
        {"strength": "high", "tests": ["xss"], "import_graphql": True, "logged_in": True},
        "baseline",
    )
    assert set(base) == {"max_minutes", "ajax", "speed", "tech", "sensitivity"}


def test_speed_sets_threads_and_delay() -> None:
    for name, pace in zap_options.SPEEDS.items():
        plan = _plan(speed=name, ajax=True)
        assert _job(plan, "spider")["parameters"]["threadCount"] == pace.spider_threads
        assert _job(plan, "spiderAjax")["parameters"]["numberOfBrowsers"] == pace.ajax_browsers
        scan = _job(plan, "activeScan")["parameters"]
        assert scan["threadPerHost"] == pace.scan_threads and scan["delayInMs"] == pace.delay_ms
    gentle, fast = zap_options.SPEEDS["gentle"], zap_options.SPEEDS["fast"]
    assert gentle.scan_threads < fast.scan_threads and gentle.delay_ms > fast.delay_ms
    # Unknown speed in a hand-built call: the gentle default.
    assert _job(_plan(speed="x"), "spider")["parameters"]["threadCount"] == gentle.spider_threads


def test_tech_stack_excludes_what_the_app_does_not_use() -> None:
    assert "technology" not in _plan()["env"]["contexts"][0]  # default: all
    ctx = _plan(tech=["php", "mysql", "apache", "linux"])["env"]["contexts"][0]
    excluded = ctx["technology"]["exclude"]
    assert "Db.MySQL" not in excluded and "Language.PHP" not in excluded
    assert {"Db.Microsoft SQL Server", "Language.ASP", "WS.IIS", "OS.Windows"} <= set(excluded)
    assert "include" not in ctx["technology"]  # ZAP keeps every tech we don't name


def test_what_to_test_for_turns_rule_groups_off() -> None:
    policy = _job(_plan(), "activeScan")["policyDefinition"]
    assert "rules" not in policy  # default: everything
    policy = _job(_plan(tests=["database", "xss"]), "activeScan")["policyDefinition"]
    off = {r["id"] for r in policy["rules"]}
    assert all(r["threshold"] == "Off" for r in policy["rules"])
    assert 40046 in off and 6 in off and 90020 in off  # SSRF, path traversal, command injection
    assert 40018 not in off and 40012 not in off  # SQL injection and XSS still run


def test_strength_and_sensitivity_set_the_policy() -> None:
    policy = _job(_plan(strength="high", sensitivity="sure"), "activeScan")["policyDefinition"]
    assert policy == {"defaultStrength": "High", "defaultThreshold": "High"}
    policy = _job(_plan(sensitivity="all"), "activeScan")["policyDefinition"]
    assert policy["defaultThreshold"] == "Low" and policy["defaultStrength"] == "Medium"


def test_sure_only_drops_low_confidence_alerts() -> None:
    def alert(pid: str, confidence: str) -> dict[str, object]:
        return {"pluginid": pid, "riskcode": "2", "confidence": confidence, "name": pid}

    report = {
        "site": [{"@name": "https://x.example", "alerts": [alert("1", "1"), alert("2", "3")]}]
    }
    normal = zap.parse_zap_report(report)
    assert {f.check_id for f in normal} == {"zap.1", "zap.2"}  # the guess shown as "possible"
    sure = zap.parse_zap_report(report, sure_only=True)
    assert {f.check_id for f in sure} == {"zap.2"}
    assert len(zap.parse_zap_report(REPORT, sure_only=True)) == len(zap.parse_zap_report(REPORT))


def test_graphql_import_job() -> None:
    assert not any(j["type"] == "graphql" for j in _plan()["jobs"])
    plan = _plan(graphql="https://shop.example/graphql")
    types = [j["type"] for j in plan["jobs"]]
    assert types.index("graphql") < types.index("activeScan")
    assert _job(plan, "graphql")["parameters"] == {"endpoint": "https://shop.example/graphql"}
    assert zap.scan_hosts("shop.example", None, None, "https://api.shop.example/graphql") == {
        "shop.example",
        "api.shop.example",
    }


def test_sure_only_keeps_hidden_guesses_open(
    db: Session, fake_zap: dict[str, Any], bad_app: FakeSite
) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": bad_app.url}).json()["id"]
    app = db.get(App, app_id)
    assert app is not None
    guess = FindingIn(
        check_id="zap.10055",
        category=Category.security,
        severity=Severity.info,
        title="CSP guess",
        location=bad_app.url + "/#zap-10055",
        evidence={"plugin_id": "10055", "possible": True, "scan_type": "passive"},
    )
    record_results(db, app, "zap", [guess])
    db.commit()
    fake_zap["base"] = bad_app.url
    fake_zap["runs"] = [({}, {}), ({}, {})]
    sure = {"zap_baseline": {"sensitivity": "sure"}}
    r = c.post("/api/scans", json={"app_id": app_id, "kinds": ["zap_baseline"], "options": sure})
    assert r.status_code == 201, r.text
    while run_one(db):
        pass
    db.expire_all()
    assert db.query(Finding).filter_by(check_id="zap.10055").one().status == "open"
    # A normal run would show the guess, so not seeing it there means it's gone.
    c.post("/api/scans", json={"app_id": app_id, "kinds": ["zap_baseline"]})
    while run_one(db):
        pass
    db.expire_all()
    assert db.query(Finding).filter_by(check_id="zap.10055").one().status == "fixed"


def test_api_cleans_zap_options_when_queuing(
    db: Session, allow_local: None, bad_app: FakeSite
) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": bad_app.url}).json()["id"]
    r = c.post(
        "/api/scans",
        json={
            "app_id": app_id,
            "kinds": ["zap_baseline"],
            "options": {"zap_baseline": {"speed": "warp", "max_minutes": 500, "strength": "high"}},
        },
    )
    assert r.status_code == 201, r.text
    job = db.query(Job).filter_by(kind="zap_baseline").one()
    opts = job.payload["options"]
    assert opts["speed"] == "gentle" and opts["max_minutes"] == 20
    assert "strength" not in opts  # attack-only, dropped for a passive run
    # No options sent: the job still carries the cleaned defaults.
    c.post("/api/scans", json={"app_id": app_id, "kinds": ["zap_full"]})
    full = db.query(Job).filter_by(kind="zap_full").one()
    assert full.payload["options"] == zap_options.normalize(None, "full")


def test_graphql_endpoint_setting_stays_on_the_apps_host(
    db: Session, allow_local: None, bad_app: FakeSite
) -> None:
    c = client()
    setup_admin(c)
    app = c.post("/api/apps", json={"url": bad_app.url}).json()
    r = c.patch(f"/api/apps/{app['id']}", json={"graphql_url": "/graphql"})
    assert r.status_code == 200 and r.json()["graphql_url"] == bad_app.url + "/graphql"
    r = c.patch(f"/api/apps/{app['id']}", json={"graphql_url": "https://evil.example/graphql"})
    assert r.status_code == 422
    r = c.patch(f"/api/apps/{app['id']}", json={"graphql_url": "//evil.example/graphql"})
    assert r.status_code == 422
    r = c.patch(f"/api/apps/{app['id']}", json={"graphql_url": ""})
    assert r.status_code == 200 and r.json()["graphql_url"] is None


def test_options_reach_the_plan_against_the_fake_site(
    db: Session, fake_zap: dict[str, Any], bad_app: FakeSite, monkeypatch: Any
) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": bad_app.url}).json()["id"]
    c.patch(f"/api/apps/{app_id}", json={"graphql_url": "/graphql"})
    fake_zap["base"] = bad_app.url
    fake_zap["runs"] = [({"10038": "CSP Header Not Set"}, {"40018": "SQL Injection"})]
    plans: list[dict[str, Any]] = []
    real_run = zap.run_zap_plan

    def capture(plan_path: str, timeout: int) -> dict[str, object]:
        plans.append(json.loads((fake_zap["work"] / Path(plan_path).name).read_text()))
        return real_run(plan_path, timeout)

    monkeypatch.setattr(zap, "run_zap_plan", capture)
    opts = {
        "speed": "fast",
        "tech": ["php", "mysql"],
        "tests": ["database"],
        "sensitivity": "sure",
        "import_graphql": True,
    }
    r = c.post(
        "/api/scans", json={"app_id": app_id, "kinds": ["zap_full"], "options": {"zap_full": opts}}
    )
    assert r.status_code == 201, r.text
    while run_one(db):
        pass
    assert {j.status for j in db.query(Job)} == {"done"}
    (plan,) = plans
    assert _job(plan, "graphql")["parameters"]["endpoint"] == bad_app.url + "/graphql"
    assert _job(plan, "activeScan")["parameters"]["threadPerHost"] == 4
    assert "Db.MySQL" not in plan["env"]["contexts"][0]["technology"]["exclude"]
    assert _job(plan, "activeScan")["policyDefinition"]["defaultThreshold"] == "High"
    assert {f.check_id for f in db.query(Finding)} == {"zap.10038", "zap.40018"}


def _skipped(plan: dict[str, Any], url: str) -> bool:
    excludes = plan["env"]["contexts"][0].get("excludePaths", [])
    return any(re.fullmatch(pattern, url) for pattern in excludes)


@pytest.mark.parametrize(
    "path",
    [
        "/logout",
        "/account/delete",
        "/orders/5/CANCEL",
        "/unsubscribe?list=1",
        "/pay",
        "/payment/new",
        "/checkout/step-2",
        "/settings?action=delete",
    ],
)
def test_a_logged_in_scan_never_touches_the_deny_list(path: str) -> None:
    assert _skipped(_plan(logged_in=True), f"https://shop.example{path}")


@pytest.mark.parametrize("path", ["", "/", "/account", "/orders/5", "/settings?tab=profile"])
def test_the_deny_list_leaves_other_pages_in(path: str) -> None:
    assert not _skipped(_plan(logged_in=True), f"https://shop.example{path}")


def test_the_deny_list_reads_the_path_not_the_host() -> None:
    plan = zap.build_plan(
        "https://pay.example",
        "pay.example",
        mode="baseline",
        proxy_host="worker",
        proxy_port=5555,
        report_path="/zap/wrk/r.json",
        logged_in=True,
    )
    assert not _skipped(plan, "https://pay.example/account")
    assert _skipped(plan, "https://pay.example/pay")


def test_the_deny_list_adds_to_the_scan_scope() -> None:
    plan = _plan(logged_in=True, exclude=["/admin"])
    assert _skipped(plan, "https://shop.example/admin/users")
    assert _skipped(plan, "https://shop.example/logout")


def test_a_scan_that_isnt_logged_in_has_no_deny_list() -> None:
    assert "excludePaths" not in _plan()["env"]["contexts"][0]


def test_the_logged_in_option_reaches_the_plan(
    db: Session, fake_zap: dict[str, Any], bad_app: FakeSite, monkeypatch: Any
) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": bad_app.url}).json()["id"]
    fake_zap["base"] = bad_app.url
    fake_zap["runs"] = [({"10038": "CSP Header Not Set"}, {"40018": "SQL Injection"})]
    plans: list[dict[str, Any]] = []
    real_run = zap.run_zap_plan

    def capture(plan_path: str, timeout: int) -> dict[str, object]:
        plans.append(json.loads((fake_zap["work"] / Path(plan_path).name).read_text()))
        return real_run(plan_path, timeout)

    monkeypatch.setattr(zap, "run_zap_plan", capture)
    options = {"zap_full": {"logged_in": True}}
    r = c.post("/api/scans", json={"app_id": app_id, "kinds": ["zap_full"], "options": options})
    assert r.status_code == 201, r.text
    while run_one(db):
        pass
    (plan,) = plans
    assert _skipped(plan, f"{bad_app.url}/logout")
