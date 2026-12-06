"""Tests for the logged-in visit with two test accounts against the fake test site's signed-in
part (tests.site.accounts): what it flags (another account reads an invoice, prefs and a
Supabase-style table; notes served with no session), what it leaves alone (the endpoint that
refuses, shared and public answers), that it only reads (no POST after signing in, never a
logout or delete address, redirects to one not followed), that a failed sign-in and a firewall
end as "couldn't check" with older issues left open, and that no secret or body reaches the
stored result, an issue, the job's error or the log.

Uses: worker.jobs.access, app.services (report_runs, re_exposure, findings), the fake test site,
Chromium. Used by: pytest.
"""

import json
import logging
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import App, CheckResult, Event, Finding, Job
from app.services import re_exposure
from app.services.findings import record_results
from app.services.report_runs import classify
from core.findings import Category, FindingIn, Severity
from tests.helpers import client, setup_admin
from tests.site.accounts import ALICE, BOB, BODY_CANARY, COOKIE, User
from tests.site.server import FakeSite
from tests.threat_fakes import add_app
from worker.jobs.access import replay, run, signin
from worker.jobs.access.guard import Seen
from worker.jobs.access.visit import AccountVisit
from worker.main import run_one

CAN_READ = "access.other_account_can_read"
OPEN = "access.open_without_login"
SAME = "access.same_for_other_account"
IN_RESPONSE = "access.other_account_in_response"
NEVER = {"/acct/logout", "/acct/end", "/acct/account/delete"}


@pytest.fixture(autouse=True)
def _fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(replay, "PAUSE", 0.0)
    monkeypatch.setattr(signin, "FORM_GONE_MS", 2_500)


def _form(site: FakeSite, user: User) -> dict[str, Any]:
    return {
        "method": "form",
        "login_url": f"{site.url}/acct/login",
        "username": user.email,
        "password": user.password,
    }


def _app(site: FakeSite, a: dict[str, Any] | None = None) -> tuple[TestClient, int]:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": site.url}).json()["id"]
    for slot, body in (("a", a or _form(site, ALICE)), ("b", _form(site, BOB))):
        r = c.put(f"/api/apps/{app_id}/test-accounts/{slot}", json=body)
        assert r.status_code == 200, r.text
    return c, app_id


def _run(db: Session, c: TestClient, app_id: int) -> tuple[dict[str, Any], Job]:
    r = c.post("/api/scans", json={"app_id": app_id, "kind": "access_check"})
    assert r.status_code in (200, 201), r.text
    while run_one(db):
        pass
    db.expire_all()
    result = (
        db.query(CheckResult)
        .filter_by(app_id=app_id, source="access_check")
        .order_by(CheckResult.id.desc())
        .first()
    )
    job = db.query(Job).filter_by(kind="access_check").order_by(Job.id.desc()).first()
    assert job is not None and job.status == "done", job.last_error if job else "no job"
    assert result is not None, "the logged-in visit stored no result"
    return result.data, job


def _issues(db: Session, app_id: int) -> dict[tuple[str, str], Finding]:
    rows = db.query(Finding).filter_by(app_id=app_id, source="access_check", status="open")
    return {(f.check_id, f.location.split("/acct/", 1)[-1].split("?")[0]): f for f in rows}


def _everything_stored(db: Session, app_id: int) -> str:
    rows: list[Any] = [r.data for r in db.query(CheckResult).filter_by(app_id=app_id)]
    for f in db.query(Finding).filter_by(app_id=app_id):
        rows.append([f.title, f.location, f.summary, f.evidence, f.fix])
    rows += [[j.last_error, j.payload] for j in db.query(Job)]
    rows += [[e.message, e.data] for e in db.query(Event)]
    return json.dumps(rows, default=str)


def test_flags_what_another_account_can_read_and_only_reads(
    db: Session, allow_local: None, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    with FakeSite("bad") as site:
        c, app_id = _app(site)
        data, _ = _run(db, c, app_id)
        portal = site.portal
        tokens = list(portal.sessions)

    assert data["accounts"]["a"]["signed_in"] and data["accounts"]["b"]["signed_in"]
    found = _issues(db, app_id)
    # Proven: account B got account A's answer.
    invoice = found[(CAN_READ, "api/invoices/1001")]
    assert invoice.severity == "critical"
    assert invoice.evidence["proof"] == "marker" and invoice.evidence["marker"] == "email"
    assert invoice.evidence["as_b"]["status"] == 200
    assert invoice.evidence["no_session"]["status"] == 401
    assert invoice.evidence["as_a"]["fingerprint"] == invoice.evidence["as_b"]["fingerprint"]
    assert found[(CAN_READ, "api/prefs/1001")].evidence["proof"] == "equivalent"
    table = found[(CAN_READ, "rest/v1/todos")]
    assert table.evidence["supabase_table"] == "todos"
    assert "row-level security" in table.summary and "auth.uid()" in table.fix
    # Proven: served with no session at all.
    assert found[(OPEN, "api/notes/1001")].evidence["same_answer_for"] == "both"
    # Lower confidence: worded as "it looks like", labelled Possible, never critical.
    look = found[(SAME, "api/support/1001")]
    assert look.severity == "info" and look.evidence["possible"] is True
    assert look.title.startswith("It looks like")
    assert look.evidence["personal_data"] == {"email": 1, "phone": 1}
    team = found[(IN_RESPONSE, "api/team")]
    assert team.severity == "medium" and team.evidence["possible"] is True
    # Not flagged: the endpoint that refuses, and answers that are the same for everyone.
    assert len(found) == 6, sorted(found)
    counts = data["replay"]
    assert counts["refused"] >= 1 and counts["shared"] >= 1 and counts["same_for_all"] >= 1

    # GET only: the two logins are the only POSTs the site ever got.
    assert [h for h in portal.hits if h[0] == "POST"] == [("POST", "/acct/login")] * 2
    assert data["accounts"]["a"]["refused_requests"] >= 1
    # The deny-list: never asked for, not even through a redirect or a link named "Sign out".
    paths = {path for _, path in portal.hits}
    assert not paths & NEVER
    assert "/acct/go" in paths  # the redirect to logout was read, and not followed
    assert "/acct/moved" in paths and "/acct/orders" in paths  # an ordinary redirect is
    assert "/acct/logout" in data["accounts"]["a"]["skipped_addresses"]

    # What is stored: address, status, size, type, fingerprint, kinds of data. Nothing else.
    row = next(r for r in data["answers"] if r["url"].endswith("/acct/api/invoices/1001"))
    assert set(row) == {
        "account",
        "url",
        "method",
        "status",
        "bytes",
        "content_type",
        "fingerprint",
        "personal_data",
    }
    assert row["method"] == "GET" and row["personal_data"] == {"email": 1}
    stored = _everything_stored(db, app_id) + caplog.text
    for secret in (ALICE.password, BOB.password, ALICE.jwt, BOB.jwt, BODY_CANARY, *tokens):
        assert secret not in stored
    assert len(tokens) == 2

    # The Exposure page shows it with its other answers and in the fix plan.
    app = db.get(App, app_id)
    assert app is not None
    exposure = re_exposure.build(db, app)
    row = next(g for g in exposure["gives_away"] if g["key"] == "accounts")
    assert row["exposed"] is True
    assert CAN_READ in {p["check_id"] for p in exposure["plan"]}


def test_good_site_has_nothing_proven(db: Session, allow_local: None) -> None:
    with FakeSite("good") as site:
        c, app_id = _app(site)
        data, _ = _run(db, c, app_id)
    found = _issues(db, app_id)
    # Only the answer that is the same for everyone and holds a support address is left.
    assert {check for check, _ in found} == {SAME}
    assert data["replay"]["refused"] >= 4
    app = db.get(App, app_id)
    assert app is not None
    row = next(g for g in re_exposure.build(db, app)["gives_away"] if g["key"] == "accounts")
    assert row["exposed"] is False


def _old_issue(db: Session, app_id: int, site: FakeSite) -> None:
    app = db.get(App, app_id)
    assert app is not None
    old = FindingIn(
        check_id=CAN_READ,
        category=Category.security,
        severity=Severity.critical,
        title="Account B can read account A's data",
        location=f"{site.url}/acct/api/invoices/1001",
    )
    record_results(db, app, "access_check", [old])
    db.commit()


def test_failed_sign_in_is_couldnt_check_not_clean(
    db: Session, allow_local: None, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    with FakeSite("bad") as site:
        c, app_id = _app(site)
        _old_issue(db, app_id, site)
        site.portal.passwords[BOB.email] = "changed-on-the-site"
        data, job = _run(db, c, app_id)
    reason = data["couldnt_check"]["reason"]
    assert reason.startswith("Couldn't sign in as test account B")
    assert set(data) == {"couldnt_check"}  # no answers, no "passed"
    assert (CAN_READ, "api/invoices/1001") in _issues(db, app_id)  # the older issue stays open
    outcome = classify(job, data, None, app_id)
    assert (outcome.kind, outcome.label, outcome.looked) == ("blocked", "Couldn't check", False)
    assert outcome.action == {
        "label": "Check the test accounts",
        "to": f"/apps/{app_id}/settings#test-accounts",
    }
    app = db.get(App, app_id)
    assert app is not None
    db.query(Finding).delete()
    db.commit()
    row = next(g for g in re_exposure.build(db, app)["gives_away"] if g["key"] == "accounts")
    assert row["exposed"] is None and "Couldn't sign in" in row["note"]
    stored = _everything_stored(db, app_id) + caplog.text
    assert BOB.password not in stored and ALICE.password not in stored


def test_firewall_block_is_couldnt_check(db: Session, allow_local: None) -> None:
    with FakeSite("bad") as site:
        c, app_id = _app(site)
        _old_issue(db, app_id, site)
        site.changes["challenge"] = "vercel"
        data, job = _run(db, c, app_id)
    assert data["blocked"]["vendor"] == "Vercel"
    assert (CAN_READ, "api/invoices/1001") in _issues(db, app_id)
    assert classify(job, data, None, app_id).label == "Couldn't check"


def test_pasted_session_works_like_a_login(db: Session, allow_local: None) -> None:
    with FakeSite("bad") as site:
        login = httpx.post(
            f"{site.url}/acct/login", data={"email": ALICE.email, "password": ALICE.password}
        )
        cookie = f"{COOKIE}={login.cookies[COOKIE]}"
        pasted = {"method": "session", "cookie": f"Cookie: {cookie}", "identifier": ALICE.email}
        c, app_id = _app(site, pasted)
        # No login page to land on: the visit starts from the app's key pages.
        pages = {"key_pages": [f"{site.url}/acct/home"]}
        assert c.patch(f"/api/apps/{app_id}", json=pages).status_code == 200
        site.portal.hits.clear()
        data, _ = _run(db, c, app_id)
        hits = list(site.portal.hits)
        found = _issues(db, app_id)
        # The site gets fixed: the next visit asks again, is refused, and the issues close.
        site.portal.mode = "good"
        _run(db, c, app_id)
        after = _issues(db, app_id)
    assert data["accounts"]["a"]["method"] == "session"
    assert (CAN_READ, "api/invoices/1001") in found and (OPEN, "api/notes/1001") in found
    assert {check for check, _ in after} == {SAME}
    assert [h for h in hits if h[0] == "POST"] == [("POST", "/acct/login")]  # B's login only
    assert login.cookies[COOKIE] not in _everything_stored(db, app_id)


def test_nothing_to_compare_is_not_a_pass(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    """Both accounts signed in, but no address with an ID in it was fetched: couldn't check."""
    app = add_app(db)
    db.commit()
    c = client()
    setup_admin(c)
    for slot, name in (("a", "alice@shop.example"), ("b", "bob@shop.example")):
        body = {
            "method": "form",
            "login_url": "https://shop.example/login",
            "username": name,
            "password": "pw-of-a-test-account",
        }
        assert c.put(f"/api/apps/{app.id}/test-accounts/{slot}", json=body).status_code == 200

    def fake_visit(account: Any, **_: Any) -> AccountVisit:
        out = AccountVisit(account, signed_in=True, pages=["https://shop.example/"])
        me = json.dumps({"plan": "free", "theme": "dark", "language": "en"}).encode()
        out.seen = [Seen("https://shop.example/api/me", 200, "application/json", False, me, {}, {})]
        return out

    monkeypatch.setattr(run, "visit_as", fake_visit)
    data, job = _run(db, c, app.id)
    assert data["couldnt_check"]["reason"] == run.NOTHING_TO_ASK
    assert data["accounts"]["a"]["signed_in"] and data["replay"]["addresses"] == 0
    assert classify(job, data, None, app.id).label == "Couldn't check"
