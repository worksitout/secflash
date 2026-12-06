"""Tests for the What ran classifier: each way a check can end (done, blocked by the host's
firewall, partial, crashed or out of memory, skipped for missing setup, not applicable, failed)
gets its own kind, words and action, from the job's status, last error and stored result.

Uses: app.services.report_runs. Used by: pytest.
"""

from datetime import timedelta

from app.db import utcnow
from app.models import Job
from app.services.report_runs import classify, run_line, worst


def _job(kind: str, status: str = "done", error: str = "", attempts: int = 1) -> Job:
    now = utcnow()
    return Job(
        kind=kind,
        status=status,
        last_error=error,
        attempts=attempts,
        locked_at=now - timedelta(seconds=40),
        finished_at=now,
    )


BLOCK = {"vendor": "Vercel", "kind": "challenge", "evidence": "x-vercel-mitigated", "check": ""}


def test_done_and_retry() -> None:
    assert classify(_job("headers"), {}, None, 1).kind == "done"
    retried = classify(
        _job("zap_full", error="the worker stopped (out of memory?)", attempts=2), {}, None, 1
    )
    assert retried.kind == "done" and "ran out of memory" in retried.note


def test_blocked_by_host() -> None:
    o = classify(_job("load_test"), {"first_blocked_at": 29}, {**BLOCK, "check": "load_test"}, 1)
    assert o.kind == "blocked" and o.label == "Stopped" and "after 28 requests" in o.note
    assert o.action == {"label": "How to let SecFlash through", "to": "/docs/host-firewall-blocks"}
    h = classify(_job("headers"), {}, {**BLOCK, "check": "headers"}, 1)
    assert h.label == "Blocked" and "unreliable" in h.note


def test_partial_shows_progress() -> None:
    o = classify(_job("lookalike"), {"partial": True, "checked": 378, "total": 379}, None, 1)
    assert o.kind == "partial" and o.progress == "378 of 379 names checked"
    e = classify(_job("attack_surface"), {"errors": ["crt.sh: timed out"]}, None, 1)
    assert e.kind == "partial" and "crt.sh" in e.note


def test_crashed_and_out_of_memory() -> None:
    boom = "RuntimeError: locust produced no stats\nTraceback (most recent call last):\n..."
    o = classify(_job("load_test", "failed", boom), None, None, 1)
    assert o.kind == "crashed" and o.note == "locust produced no stats"
    assert o.action == {"label": "Run again", "rerun": "load_test"}
    oom = classify(
        _job("zap_full", "failed", "the worker stopped while running (out of memory?)"),
        None,
        None,
        1,
    )
    assert oom.kind == "crashed" and oom.label == "Ran out of memory"


def test_setup_missing_links_to_the_setting() -> None:
    key = classify(_job("speed"), {"skipped": "Add your Google API key in Settings."}, None, 1)
    assert key.kind == "setup" and key.action and key.action["to"] == "?integrations=google"
    repo = classify(
        _job("code_scan", "failed", "no GitHub repo connected (App settings)"), None, None, 7
    )
    assert repo.kind == "setup" and repo.action and repo.action["to"] == "/apps/7/settings"
    api = classify(_job("api_test", "failed", "no OpenAPI spec for this app"), None, None, 7)
    assert api.kind == "setup"


def test_not_applicable() -> None:
    o = classify(
        _job("lookalike", "failed", "lookalike needs a domain name, not an IP"), None, None, 1
    )
    assert o.kind == "not_applicable" and "IP address" in o.note
    dns = classify(_job("email_dns"), {"skipped": "not a domain name"}, None, 1)
    assert dns.kind == "not_applicable"


def test_plain_failure_and_worst() -> None:
    o = classify(_job("code_scan", "failed", "GitHub said 404"), None, None, 1)
    assert o.kind == "failed" and o.action and o.action["label"] == "Run again"
    done = classify(_job("headers"), {}, None, 1)
    assert worst([done, o]) is o and worst([done]) is None


def test_run_line() -> None:
    job = _job("speed")
    line = run_line(
        job,
        classify(job, {"strategies": ["mobile", "desktop"]}, None, 1),
        {"strategies": ["mobile", "desktop"]},
    )
    assert line["note"] == "Mobile and desktop" and line["duration_s"] == 40
    assert line["outcome"]["kind"] == "done"
