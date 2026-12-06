"""Tests for the short body of an alert about one issue: a leaked key says only whether it still
works or may not be a real key (never the no-git-history caveat), any other issue keeps a short
first sentence of its summary or nothing, and the issue itself keeps its full summary.

Uses: app.services (alert_text, findings), worker.jobs.code_upload. Used by: pytest.
"""

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, App, Finding
from app.services.alert_text import KEY_GENERIC, KEY_REVOKED, KEY_WORKS, alert_body
from app.services.findings import record_results
from app.services.projects import default_project
from core.findings import Category, FindingIn, Severity
from worker.jobs.code_upload import GENERIC_NOTE, LEAK_SUMMARY

LIVE = (
    "It is in this file of the uploaded code. An upload has no git history, so we can't say "
    "whether it was also committed earlier. The rule is a generic pattern, so it may not be a "
    "real key: check it before rotating."
)


def _f(check: str, summary: str = "", **evidence: Any) -> Finding:
    return Finding(check_id=check, summary=summary, evidence=evidence, title="t")


def test_a_generic_key_says_only_that_it_may_not_be_real() -> None:
    body = alert_body(_f("code.secret.generic-password", LIVE, rule="generic-password"))
    assert body == KEY_GENERIC == "May not be a real key: check before rotating."
    assert "git history" not in body
    assert alert_body(_f("keys.generic-api-key", "Found in app.js.")) == KEY_GENERIC


def test_a_key_that_works_or_was_revoked_says_so() -> None:
    works = _f("code.secret.generic-password", LIVE, rule="generic-password", key_status="works")
    assert alert_body(works) == KEY_WORKS  # a working key matters more than the rule
    revoked = _f(
        "code.secret.aws-access-token", "...", rule="aws-access-token", key_status="revoked"
    )
    assert alert_body(revoked) == KEY_REVOKED
    # A provider's key with nothing more to say: the title says what and where.
    assert (
        alert_body(_f("code.secret.stripe-key", "It is still in this file.", rule="stripe")) == ""
    )


def test_other_issues_keep_a_short_first_sentence_or_nothing() -> None:
    short = _f("tls.cert_expiring", "The certificate expires in 9 days. Renew it with your host.")
    assert alert_body(short) == "The certificate expires in 9 days."
    long = _f("headers.csp_missing", "A very long first sentence " * 8 + ". Second.")
    assert alert_body(long) == ""
    assert alert_body(_f("uptime.down")) == ""


def test_the_alert_is_short_and_the_issue_keeps_its_summary(db: Session) -> None:
    app = App(project_id=default_project(db).id, name="shop", url="https://s.example", host="s")
    db.add(app)
    db.commit()
    key = FindingIn(
        check_id="code.secret.generic-password",
        category=Category.code,
        severity=Severity.medium,
        title="A generic-password is in data/static/users.yml",
        location="upload/data/static/users.yml:3",
        summary=LEAK_SUMMARY + GENERIC_NOTE,
        evidence={"rule": "generic-password"},
    )
    record_results(db, app, "code", [key])
    record_results(db, app, "code", [])
    record_results(db, app, "code", [key])
    (alert,) = db.scalars(select(Alert).where(Alert.kind == "issue_came_back"))
    assert alert.message == KEY_GENERIC
    issue = db.scalars(select(Finding)).one()
    assert issue.summary == LEAK_SUMMARY + GENERIC_NOTE  # the issue page keeps it all
