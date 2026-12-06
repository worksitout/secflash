"""Tests for the plain error words in the report: Google's HTTP errors for real-visitor data and
PageSpeed Insights become sentences with the fix and the Google Cloud link, other HTTP errors get a
short meaning, a missing branch becomes a setup step, unknown errors stay as they were, and a
CrUX-only failure shows only in Speed's Real visitors subgroup.

Uses: app.services.plain_errors, app.services.report_runs, app.services.integrations.
Used by: pytest.
"""

from datetime import timedelta

from app.db import utcnow
from app.models import Job
from app.services.integrations import GOOGLE_APIS
from app.services.plain_errors import plain_error, plain_errors
from app.services.report_runs import classify


def _job(kind: str, status: str = "done", error: str = "") -> Job:
    now = utcnow()
    return Job(
        kind=kind,
        status=status,
        last_error=error,
        attempts=1,
        locked_at=now - timedelta(seconds=5),
        finished_at=now,
    )


def test_crux_403_says_what_to_turn_on() -> None:
    p = plain_error("CrUX (mobile): HTTP 403 from chromeuxreport.googleapis.com")
    assert p.text.startswith("Real-visitor data (Chrome UX Report) isn't turned on")
    assert "Optional" in p.text and "HTTP" not in p.text
    assert p.action == {"label": "Turn it on in Google Cloud", "href": GOOGLE_APIS["crux"][1]}
    assert p.part == "crux"


def test_other_google_and_http_errors() -> None:
    psi = plain_error("https://a.test/ (mobile): HTTP 403 from www.googleapis.com")
    assert "PageSpeed Insights API" in psi.text and psi.action
    assert psi.action["href"] == GOOGLE_APIS["psi"][1]
    assert "quota" in plain_error("x (desktop): HTTP 429 from www.googleapis.com").text
    assert (
        "no real-visitor data"
        in plain_error("CrUX (mobile): HTTP 404 from chromeuxreport.googleapis.com").text
    )
    assert "server error" in plain_error("crt.sh: HTTP 502 from crt.sh").text
    assert "too long" in plain_error("CrUX (mobile): ReadTimeout talking to x.test").text


def test_unknown_error_is_kept() -> None:
    assert plain_error("crt.sh: timed out").text == "crt.sh: timed out"


def test_mobile_and_desktop_fail_once() -> None:
    errs = [
        "CrUX (mobile): HTTP 403 from chromeuxreport.googleapis.com",
        "CrUX (desktop): HTTP 403 from chromeuxreport.googleapis.com",
    ]
    assert len(plain_errors(errs)) == 1


def test_partial_speed_names_the_part_and_links_the_fix() -> None:
    data = {"errors": ["CrUX (mobile): HTTP 403 from chromeuxreport.googleapis.com"]}
    o = classify(_job("speed"), data, None, 1)
    assert o.kind == "partial" and "Some parts failed" not in o.note
    assert o.action and o.action["href"].startswith("https://console.cloud.google.com/")
    assert o.extra["only_subgroups"] == [400]


def test_missing_branch_is_setup() -> None:
    err = "RuntimeError: Git clone failed: fatal: Remote branch main not found in upstream origin"
    o = classify(_job("code_scan", "failed", err), None, None, 7)
    assert o.kind == "setup" and "no branch named “main”" in o.note
    assert o.action == {"label": "Open App settings", "to": "/apps/7/settings"}
