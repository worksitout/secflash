"""Tests for the hourly drift check, one look after another, against the fake test site and a fake
DNS table: the first look is quiet, a real change makes one row, a failed read (an error page, a
firewall's block page, a failed lookup, no certificate) makes none, one look sends at most one
alert, and at most 5 requests reach the app.

Uses: worker.jobs.drift, app.models, app.services.alerts, tests.drift_helpers, the fake test site.
Used by: pytest.
"""

from collections.abc import Callable
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import AppDrift
from app.services.alerts import ALL_KINDS, save_enabled_kinds
from core.targets import TargetBlocked
from tests.drift_helpers import DNS, HOST, add_app, alerts, fake, look, unread
from tests.site.server import FakeSite
from worker.jobs.drift import read
from worker.jobs.drift.run import ALERT_KIND

# --- reading -------------------------------------------------------------------------------------


def test_dns_records_come_back_sorted_with_ns_from_the_domain(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(read, "dns_lookup", fake(DNS))
    reading = read.Reading()
    read.read_dns(HOST, reading)
    assert reading.dns == {
        "A": ["203.0.113.5"],
        "AAAA": [],
        "CNAME": [],
        "MX": ["mail.fakeshop.test"],
        "TXT": ["v=spf1 -all"],
        "NS": ["ns1.dns.example", "ns2.dns.example"],
    }
    assert reading.unread == []


def test_a_failed_lookup_is_left_out_and_noted(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(read, "dns_lookup", fake({**DNS, (HOST, "MX"): None}))
    reading = read.Reading()
    read.read_dns(HOST, reading)
    assert "MX" not in reading.dns and reading.dns["A"] == ["203.0.113.5"]
    assert reading.unread == [{"part": "DNS", "why": "the lookup failed for MX"}]


def test_a_resolver_that_is_down_isnt_waited_for(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[str] = []

    def down(name: str, rtype: str) -> None:
        asked.append(rtype)

    monkeypatch.setattr(read, "dns_lookup", down)
    reading = read.Reading()
    read.read_dns(HOST, reading)
    assert asked == ["A", "AAAA"] and reading.dns == {}
    assert reading.unread[0]["part"] == "DNS"


def test_a_name_with_no_address_records_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(read, "dns_lookup", fake({(HOST, "MX"): ["mail.fakeshop.test"]}))
    reading = read.Reading()
    read.read_dns(HOST, reading)
    assert reading.dns == {}
    assert reading.unread == [{"part": "DNS", "why": "the name has no address right now"}]


def test_a_certificate_that_cant_be_read_is_noted(monkeypatch: pytest.MonkeyPatch) -> None:
    def blocked(host: str, port: int) -> dict[str, Any]:
        raise TargetBlocked("address 10.0.0.1 is not a public address")

    answers: list[Callable[[str, int], dict[str, Any]]] = [
        lambda host, port: {"ok": None, "error": "could not connect: timed out"},
        lambda host, port: {"ok": False, "error": "certificate has expired"},
        blocked,
    ]
    for answer in answers:
        monkeypatch.setattr(read, "fetch_certificate", answer)
        reading = read.Reading()
        read.read_certificate("https://shop.example", reading)
        assert reading.certificate is None
        assert [u["part"] for u in reading.unread] == ["Certificate"]


def test_a_certificate_is_read_and_plain_http_has_none(monkeypatch: pytest.MonkeyPatch) -> None:
    info = {
        "ok": True,
        "fingerprint": "aa",
        "issuer": "Let's Encrypt",
        "names": ["shop.example"],
        "not_after": "2027-01-10T00:00:00+00:00",
        "protocol": "TLSv1.3",
    }
    monkeypatch.setattr(read, "fetch_certificate", lambda host, port: info)
    reading = read.Reading()
    read.read_certificate("https://shop.example", reading)
    assert reading.certificate == {k: v for k, v in info.items() if k not in ("ok", "protocol")}
    plain = read.Reading()
    read.read_certificate("http://shop.example", plain)
    assert plain.certificate is None and plain.unread == []


def test_plain_named_scripts_are_read_first_and_the_budget_holds() -> None:
    hashed = [f"https://shop.example/assets/chunk-{n:08x}.js" for n in range(1, 6)]
    plain = ["https://shop.example/app.js", "https://shop.example/cart.js"]
    known = {plain[0]: {"hash": "x", "at": "2026-11-09T10:00:00+00:00"}}
    assert read.pick(hashed + plain, known, 3) == [plain[1], plain[0], hashed[0]]
    assert read.pick(hashed + plain, known, 0) == []


# --- one look after another ----------------------------------------------------------------------


def test_the_first_look_is_quiet_and_keeps_what_it_saw(
    db: Session, bad_app: FakeSite, allow_local: None
) -> None:
    app = add_app(db, bad_app.url)
    assert look(db, app) == []
    saved = db.get_one(AppDrift, app.id)
    assert saved.checked_at is not None and saved.unread == []
    assert sorted(u.rsplit("/", 1)[1] for u in saved.state["own"]) == [
        "app.js",
        "jquery-1.12.4.min.js",
        "obfuscated.js",
    ]
    assert all(len(entry["hash"]) == 64 for entry in saved.state["own"].values())
    assert list(saved.state["seen"]["host"]) == ["localhost"]  # the third-party tracker
    assert look(db, app) == [] and alerts(db) == []


def test_a_new_third_party_script_is_one_row_and_one_alert(
    db: Session, bad_app: FakeSite, allow_local: None
) -> None:
    app = add_app(db, bad_app.url)
    look(db, app)
    bad_app.changes["scripts"] = ["http://skimmer.test/collect.js"]
    [row] = look(db, app)
    assert (row.part, row.severity) == ("scripts", "medium")
    assert row.title == "New third-party script from skimmer.test"
    assert (row.old_value, row.new_value) == ("none", "http://skimmer.test/collect.js")
    [alert] = alerts(db)
    assert alert.app_id == app.id and alert.severity == "medium"
    assert alert.title == "shop: New third-party script from skimmer.test"
    # Still there on the next look: no second row, no second alert.
    assert len(look(db, app)) == 1 and len(alerts(db)) == 1


def test_several_notable_changes_in_one_look_are_one_alert(
    db: Session, good_app: FakeSite, allow_local: None
) -> None:
    app = add_app(db, good_app.url)
    look(db, app)
    good_app.changes["scripts"] = ["http://one.test/a.js", "http://two.test/b.js"]
    good_app.changes["headers"] = {"Content-Security-Policy": None}
    rows = look(db, app)
    assert sorted(r.title for r in rows) == [
        "New third-party script from one.test",
        "New third-party script from two.test",
        "Security header removed: content-security-policy",
    ]
    [alert] = alerts(db)
    assert alert.title.startswith("shop: 3 changes, the first: ")
    assert alert.message.count("\n") == 2


def test_a_changed_own_script_is_an_info_row_without_an_alert(
    db: Session, bad_app: FakeSite, allow_local: None
) -> None:
    app = add_app(db, bad_app.url)
    look(db, app)
    bad_app.changes["files"] = {"/static/app.js": b"console.log('new build')"}
    [row] = look(db, app)
    assert (row.severity, row.title) == ("info", "The app's own scripts changed: 1 file")
    assert row.old_value.startswith("/static/app.js ") and row.old_value != row.new_value
    assert alerts(db) == []


def test_a_changed_header_value_is_an_info_row(
    db: Session, good_app: FakeSite, allow_local: None
) -> None:
    app = add_app(db, good_app.url)
    look(db, app)
    good_app.changes["headers"] = {"Referrer-Policy": "no-referrer"}
    [row] = look(db, app)
    assert (row.part, row.severity) == ("headers", "info")
    assert row.title == "Security header changed: referrer-policy"
    assert (row.old_value, row.new_value) == ("strict-origin-when-cross-origin", "no-referrer")


def test_a_csp_nonce_never_counts_as_a_change(
    db: Session, good_app: FakeSite, allow_local: None
) -> None:
    app = add_app(db, good_app.url)
    good_app.changes["headers"] = {"Content-Security-Policy": "script-src 'nonce-r4nd0mA'"}
    look(db, app)
    good_app.changes["headers"] = {"Content-Security-Policy": "script-src 'nonce-0th3rB'"}
    assert look(db, app) == []


def test_an_error_page_is_a_failed_read_not_a_change(
    db: Session, good_app: FakeSite, allow_local: None
) -> None:
    app = add_app(db, good_app.url)
    look(db, app)
    before = db.get_one(AppDrift, app.id).state["headers"]
    good_app.changes["status"] = 503  # no security headers and no scripts on this page
    assert look(db, app) == []
    assert unread(db, app) == ["Home page"]
    assert db.get_one(AppDrift, app.id).state["headers"] == before
    del good_app.changes["status"]
    assert look(db, app) == [] and unread(db, app) == []


def test_a_firewall_block_page_is_a_failed_read(db: Session, allow_local: None) -> None:
    # The first look takes 2 requests (the page and its one script); after that Cloudflare's
    # challenge page answers.
    with FakeSite("good", vendor="cloudflare", block_after=2) as site:
        app = add_app(db, site.url)
        assert look(db, app) == []
        assert look(db, app) == []
        saved = db.get_one(AppDrift, app.id)
    assert saved.unread[0]["part"] == "Home page"
    assert "firewall" in saved.unread[0]["why"]
    assert "strict-transport-security" in saved.state["headers"]


def test_a_site_that_doesnt_answer_is_a_failed_read(db: Session, allow_local: None) -> None:
    with FakeSite("good") as site:
        app = add_app(db, site.url)
        look(db, app)
    assert look(db, app) == []  # the site is gone
    assert unread(db, app) == ["Home page"]


def test_a_script_that_cant_be_read_keeps_its_hash(
    db: Session, bad_app: FakeSite, allow_local: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = add_app(db, bad_app.url)
    look(db, app)
    before = db.get_one(AppDrift, app.id).state["own"]
    monkeypatch.setattr(read, "_hash", lambda client, url: None)
    assert look(db, app) == []
    assert unread(db, app) == ["Scripts"]
    assert db.get_one(AppDrift, app.id).state["own"] == before


def test_at_most_five_requests_reach_the_app(
    db: Session, good_app: FakeSite, allow_local: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    good_app.changes["scripts"] = [f"/static/extra-{n}.js" for n in range(12)]
    asked: list[str] = []
    monkeypatch.setattr(read, "_hash", lambda client, url: asked.append(url))
    app = add_app(db, good_app.url)
    look(db, app)
    assert len(asked) == read.REQUESTS - 1  # the home page was the first
    assert len(db.get_one(AppDrift, app.id).state["own"]) == 13  # all listed, 4 read


def test_third_party_scripts_are_never_downloaded(
    db: Session, bad_app: FakeSite, allow_local: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[str] = []
    monkeypatch.setattr(read, "_hash", lambda client, url: asked.append(url))
    look(db, add_app(db, bad_app.url))
    assert len(asked) == 3 and all(url.startswith(bad_app.url) for url in asked)


def test_a_page_outside_the_scan_scope_isnt_looked_at(
    db: Session, good_app: FakeSite, allow_local: None
) -> None:
    app = add_app(db, good_app.url, scope_include="/shop/*")
    assert look(db, app) == []
    saved = db.get_one(AppDrift, app.id)
    assert "headers" not in saved.state and saved.unread == []


def test_dns_changes_and_failed_lookups(
    db: Session, good_app: FakeSite, allow_local: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = add_app(db, good_app.url, host=HOST)
    monkeypatch.setattr(read, "dns_lookup", fake(DNS))
    assert look(db, app) == []
    # SERVFAIL on the next look: nothing recorded, nothing changed.
    monkeypatch.setattr(read, "dns_lookup", fake({**DNS, (HOST, "MX"): None}))
    assert look(db, app) == [] and unread(db, app) == ["DNS"]
    monkeypatch.setattr(read, "dns_lookup", fake({**DNS, (HOST, "MX"): ["mx.evil.test"]}))
    [row] = look(db, app)
    assert (row.part, row.severity, row.title) == ("dns", "medium", "DNS MX records changed")
    assert (row.old_value, row.new_value) == ("mail.fakeshop.test", "mx.evil.test")
    assert len(alerts(db)) == 1


def test_an_alert_kind_that_is_off_still_leaves_the_row(
    db: Session, bad_app: FakeSite, allow_local: None
) -> None:
    save_enabled_kinds(db, set(ALL_KINDS) - {ALERT_KIND})
    app = add_app(db, bad_app.url)
    look(db, app)
    bad_app.changes["scripts"] = ["http://skimmer.test/collect.js"]
    assert len(look(db, app)) == 1 and alerts(db) == []


def test_a_look_after_a_long_gap_or_a_new_address_starts_over(
    db: Session, bad_app: FakeSite, good_app: FakeSite, allow_local: None
) -> None:
    app = add_app(db, bad_app.url)
    start = utcnow() - timedelta(days=30)
    look(db, app, now=start)
    bad_app.changes["scripts"] = ["http://skimmer.test/collect.js"]
    assert look(db, app, now=start + timedelta(days=8)) == []  # checks were off for a week
    app.url = good_app.url  # the app moved: other headers, other scripts
    db.commit()
    assert look(db, app, now=start + timedelta(days=8, hours=1)) == []
    assert alerts(db) == []
