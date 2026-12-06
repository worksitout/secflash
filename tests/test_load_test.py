"""Tests for the Locust load test: parsing Locust's stats, the finding thresholds, real failures vs
host blocks, and real short runs against the fake test site through the guarded proxy (one where
the site poses as Vercel and starts challenging, so the test must stop early).

Uses: worker.jobs.load_test, Locust, the fake test site. Used by: pytest.
"""

import time
from pathlib import Path

from sqlalchemy.orm import Session

from app.models import App, CheckResult, Finding, Job, Scan
from tests.helpers import client, setup_admin
from tests.site.server import FakeSite
from worker.jobs import load_test
from worker.main import run_one


def test_findings_thresholds() -> None:
    ok = {
        "requests": 100,
        "failures": 0,
        "error_rate": 0.0,
        "rps": 50,
        "median_ms": 20,
        "p95_ms": 80,
        "max_ms": 120,
    }
    assert load_test.load_findings("https://x", ok, 100) == []
    slow = {**ok, "p95_ms": 4000}
    (f,) = load_test.load_findings("https://x", slow, 100)
    assert f.check_id == "load.slow_or_errors" and f.severity == "medium"
    assert "over 4.0 s" in f.title
    errs = {**ok, "failures": 20, "error_rate": 0.2}
    (g,) = load_test.load_findings("https://x", errs, 100)
    assert "20% of requests failed" in g.title


def test_parse_stats(tmp_path: Path) -> None:
    csv = tmp_path / "s_stats.csv"
    csv.write_text(
        "Type,Name,Request Count,Failure Count,Median Response Time,Average Response Time,"
        "Min Response Time,Max Response Time,Average Content Size,Requests/s,Failures/s,"
        "50%,66%,75%,80%,90%,95%,98%,99%,99.9%,99.99%,100%\n"
        "GET,/,40,0,12,15,5,40,120,8.0,0.0,12,14,16,18,25,30,38,40,40,40,40\n"
        ",Aggregated,40,2,12,15,5,90,120,8.0,0.4,12,14,16,18,25,33,38,40,90,90,90\n"
    )
    stats = load_test.parse_stats(csv)
    assert stats is not None
    assert stats["requests"] == 40 and stats["failures"] == 2
    assert stats["p95_ms"] == 33 and stats["median_ms"] == 12
    assert round(stats["error_rate"], 2) == 0.05


def test_load_test_runs_against_fake_site(
    db: Session, allow_local: None, good_app: FakeSite
) -> None:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": good_app.url}).json()["id"]
    app = db.get(App, app_id)
    assert app is not None
    app.load_max_users = 8
    app.load_seconds = 10
    db.commit()
    c.post("/api/scans", json={"app_id": app_id, "kinds": ["load_test"]})
    while run_one(db):
        pass
    result = db.query(CheckResult).filter_by(app_id=app_id, source="load_test").one()
    assert result.data["requests"] > 0  # real traffic went through the guarded proxy
    assert result.data["error_rate"] == 0.0
    # Planned vs what really ran: the run covers the 8 s ramp (1/s) plus the 10 s hold, so the
    # plan is reached.
    assert result.data["users_planned"] == 8 and result.data["seconds_planned"] == 10
    assert 7 <= result.data["users_reached"] <= 8
    assert 0 < result.data["seconds_ran"] <= 25


def test_load_test_skips_when_scope_excludes_everything(
    db: Session, allow_local: None, good_app: FakeSite
) -> None:
    # Excluding the only path leaves nothing to hit, so the job skips before Locust runs.
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": good_app.url}).json()["id"]
    app = db.get(App, app_id)
    assert app is not None
    app.scope_exclude = "/"
    db.commit()
    c.post("/api/scans", json={"app_id": app_id, "kinds": ["load_test"]})
    while run_one(db):
        pass
    job = db.query(Job).filter_by(kind="load_test").one()
    assert job.status == "failed" and "scope" in (job.last_error or "")


def test_only_no_answer_and_5xx_count_as_real_failures() -> None:
    stats = {"requests": 100, "failures": 60, "error_rate": 0.6, "rps": 30, "median_ms": 20}
    stats |= {"p95_ms": 80, "max_ms": 120}
    # 404s and 403s are Locust failures, but say nothing about capacity.
    statuses = {"200": 40, "404": 58, "500": 1, "no answer": 1}
    bad, rate = load_test.real_failures(stats, statuses)
    assert bad == 2 and rate == 0.02
    assert load_test.load_findings("https://x", stats, 50, {"statuses": statuses}) == []
    statuses["503"] = 20
    (f,) = load_test.load_findings("https://x", stats, 50, {"statuses": statuses})
    assert f.check_id == "load.slow_or_errors" and f.evidence["statuses"]["503"] == 20


def test_a_vercel_challenge_is_reported_as_a_block_not_as_errors() -> None:
    # The live test: 883 requests, 855 "failed" because Vercel challenged the IP.
    stats = {"requests": 883, "failures": 855, "error_rate": 855 / 883, "rps": 30.0}
    stats |= {"median_ms": 170, "p95_ms": 390, "max_ms": 900}
    answers = {
        "total": 883,
        "statuses": {"200": 28, "403": 855},
        "blocked": 855,
        "block": {
            "vendor": "Vercel",
            "kind": "challenge",
            "evidence": "x-vercel-mitigated: challenge",
        },
        "first_blocked_at": 29,
        "stopped_early": False,
    }
    (f,) = load_test.load_findings("https://shop.example", stats, 50, answers)
    assert f.check_id == "load.blocked_by_host" and f.severity == "info"
    assert f.title == "Vercel's firewall blocked the load test after 28 requests"
    assert "capacity couldn't be measured" in f.summary
    assert "System Bypass" in (f.fix or "") and "preview" in (f.fix or "")
    assert f.evidence["statuses"] == {"200": 28, "403": 855}


def test_an_early_stop_says_planned_vs_reached_and_its_numbers_agree() -> None:
    # A real-shaped run: 743 visitors planned at 5 a second, Vercel challenged from the
    # 27th answer and the test stopped after 39. Locust's CSV counted 38 (one still in flight).
    stats = {"requests": 38, "failures": 11, "error_rate": 11 / 38, "rps": 10.0}
    stats |= {"median_ms": 290, "p95_ms": 480, "max_ms": 484}
    answers = {
        "total": 39,
        "statuses": {"200": 27, "403": 12},
        "blocked": 12,
        "block": {"vendor": "Vercel", "kind": "challenge", "evidence": "x-vercel-mitigated"},
        "first_blocked_at": 27,
        "stopped_early": True,
        "stopped_at": 39,
        "peak_users": 15,
    }
    (f,) = load_test.load_findings("https://shop.example", stats, 743, answers)
    ev = f.evidence
    assert ev["users_planned"] == 743 and ev["users_reached"] == 15
    assert "743 visitors were" not in f.summary and "15 of the planned 743" in f.summary
    # Every number in the text is an evidence value.
    assert f.title.endswith(f"after {ev['requests_before_block']} requests")
    assert f"After {ev['requests_before_block']} requests" in f.summary
    assert f"stopped the test after {ev['requests']} requests" in f.summary
    assert ev["requests_before_block"] == ev["first_blocked_at"] - 1 == 26
    # The preset steps name the host's steps instead of pointing at the evidence.
    from core.codes import resolve

    code = resolve("load.blocked_by_host")
    assert code is not None and code.preset is not None
    steps = " ".join(code.preset.steps)
    assert "evidence" not in steps and "System Bypass" in steps and "IP Access rule" in steps


def test_reached_users_never_claims_more_than_planned() -> None:
    assert load_test.reached_users({"peak_users": 12}, 50) == 12
    assert load_test.reached_users({"peak_users": 80}, 50) == 50
    assert load_test.reached_users({}, 50) == 50  # no count: the plan stands
    stats = {"requests": 100, "failures": 0, "error_rate": 0.0, "rps": 5.0}
    stats |= {"median_ms": 20, "p95_ms": 4000, "max_ms": 5000}
    (f,) = load_test.load_findings("https://x", stats, 743, {"peak_users": 500})
    assert f.title.startswith("Under 500 visitors") and "(of 743 planned)" in f.summary


def test_a_few_429s_in_a_long_run_are_the_apps_limit_not_a_block() -> None:
    stats = {"requests": 1000, "failures": 10, "error_rate": 0.01, "rps": 30.0}
    stats |= {"median_ms": 20, "p95_ms": 80, "max_ms": 120}
    answers = {
        "total": 1000,
        "statuses": {"200": 990, "429": 10},
        "blocked": 10,
        "block": {"vendor": "", "kind": "rate_limit", "evidence": "429"},
        "stopped_early": False,
    }
    assert load_test.host_block(answers) is None
    assert load_test.load_findings("https://x", stats, 50, answers) == []


def test_load_test_stops_when_the_host_starts_blocking(db: Session, allow_local: None) -> None:
    # The fake site poses as Vercel and challenges every request after the first 5.
    with FakeSite("good", vendor="vercel", block_after=5) as site:
        c = client()
        setup_admin(c)
        app_id = c.post("/api/apps", json={"url": site.url}).json()["id"]
        app = db.get(App, app_id)
        assert app is not None
        app.load_max_users = 8
        app.load_seconds = 60
        db.commit()
        c.post("/api/scans", json={"app_id": app_id, "kinds": ["load_test"]})
        started = time.monotonic()
        while run_one(db):
            pass
        took = time.monotonic() - started
    result = db.query(CheckResult).filter_by(app_id=app_id, source="load_test").one()
    assert result.data["stopped_early"] is True
    assert result.data["host_block"]["vendor"] == "Vercel"
    assert result.data["statuses"].get("403", 0) >= load_test.STOP_AFTER_BLOCKED
    assert took < 50  # stopped well before the 60 s run
    finding = db.query(Finding).filter_by(app_id=app_id, source="load_test").one()
    assert finding.check_id == "load.blocked_by_host" and finding.severity == "info"
    assert "after 5 requests" in finding.title
    assert f"after {finding.evidence['requests']} requests" in finding.summary
    assert result.data["users_planned"] == 8 and result.data["users_reached"] <= 8
    # The scan says its results may be unreliable from here on.
    scan = db.get(Scan, result.scan_id)
    assert scan is not None and scan.summary["host_blocked"]["check"] == "load_test"
    # No cookies or credentials in the header samples.
    for s in result.data["samples"]:
        assert not {k.lower() for k in s["headers"]} & {"set-cookie", "authorization"}


def test_run_time_covers_the_ramp_and_the_hold() -> None:
    # 743 visitors at 5/s need 149 s to start; the pop-up then promises 101 s of holding.
    assert load_test.run_time(743, 5, 101) == 149 + 101
    assert load_test.run_time(50, 5, 30) == 10 + 30
    assert load_test.run_time(2000, 1, 900) == 900  # the 15-minute cap still wins
