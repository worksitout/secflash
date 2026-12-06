"""Tests for which pages a speed test measures: the legal-page filter, the scan's own page list
(checked by the api: only the app's origin and scope, at most 20), the New scan pop-up's page
list (saved pages, then found ones, legal ones marked, capped), the default without a list
(saved pages, legal ones skipped, as an MCP scan gets), issues on pages left out staying open,
and the report and Speed page listing the pages tested. Google's APIs are mocked.

Uses: core.speed_pages, app.services.speed_pages, worker.jobs.speed, respx, the db fixture.
Used by: pytest.
"""

import threading
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy.orm import Session

from app.models import App, AppPage, Finding, Job
from app.services.projects import default_project
from core.speed_pages import MAX_PAGES, check_options, check_pages, default_pages, is_legal
from tests.helpers import client, setup_admin
from tests.test_speed import psi
from worker.jobs.speed import CRUX_URL, PSI_URL
from worker.main import run_one

BASE = "https://example.com"


@pytest.mark.parametrize(
    "path",
    [
        "/privacy",
        "/privacy-policy",
        "/en/terms-of-service",
        "/terms",
        "/tos",
        "/cookie-policy",
        "/cookies",
        "/imprint",
        "/impressum",
        "/legal/notice",
        "/gdpr",
        "/disclaimer",
        "/de/datenschutzerklaerung",
        "/agb",
        "/mentions-legales",
        "/refund-policy",
    ],
)
def test_legal_pages_are_spotted(path: str) -> None:
    assert is_legal(BASE + path)


@pytest.mark.parametrize(
    "path", ["/", "/pricing", "/blog/terminal-tips", "/determination", "/about"]
)
def test_other_pages_are_not_legal(path: str) -> None:
    assert not is_legal(BASE + path)


def test_label_counts_too() -> None:
    assert is_legal(BASE + "/p/12", "Privacy notice")


def test_default_pages_skip_legal_unless_nothing_is_left() -> None:
    saved = [(BASE + "/", "Home"), (BASE + "/privacy", ""), (BASE + "/pricing", "")]
    assert default_pages(saved, BASE) == [BASE + "/", BASE + "/pricing"]
    assert default_pages([], BASE) == [BASE + "/"]
    assert default_pages([(BASE + "/terms", "")], BASE) == [BASE + "/terms"]


def test_page_list_is_checked() -> None:
    ok = check_pages([BASE, BASE + "/pricing#plans", BASE + "/pricing"], BASE, None, None)
    assert ok == [BASE + "/", BASE + "/pricing"]
    for bad in (
        ["https://evil.example/"],
        ["https://example.com.evil.example/"],
        ["https://example.com:8443/"],
        ["http://example.com/"],
        [BASE + "/a b"],
        [],
        "https://example.com/",
        [BASE + f"/{i}" for i in range(MAX_PAGES + 1)],
    ):
        with pytest.raises(ValueError):
            check_pages(bad, BASE, None, None)
    with pytest.raises(ValueError, match="outside the scan scope"):
        check_pages([BASE + "/admin/x"], BASE, None, "/admin")
    with pytest.raises(ValueError, match="outside the scan scope"):
        check_pages([BASE + "/blog"], BASE, "/shop", None)
    assert check_options({"strategy": "mobile"}, BASE, None, None) == {"strategy": "mobile"}


def _app(db: Session, pages: list[tuple[str, str]], **kw: Any) -> App:
    app = App(project_id=default_project(db).id, name="x", url=BASE, host="example.com", **kw)
    for p, label in pages:
        app.pages.append(AppPage(url=BASE + p, label=label))
    db.add(app)
    db.commit()
    return app


def test_scan_refuses_pages_off_the_app_or_out_of_scope(db: Session) -> None:
    c = client()
    setup_admin(c)
    app = _app(db, [("/", "Home")], scope_exclude="/admin")

    def start(pages: Any) -> httpx.Response:
        body = {"app_id": app.id, "kinds": ["speed"], "options": {"speed": {"pages": pages}}}
        return c.post("/api/scans", json=body)

    r = start(["https://evil.example/"])
    assert r.status_code == 400 and "not on https://example.com" in r.json()["detail"]
    r = start([BASE + "/admin/users"])
    assert r.status_code == 400 and "outside the scan scope" in r.json()["detail"]
    assert start([BASE + f"/p{i}" for i in range(21)]).status_code == 400
    assert start([]).status_code == 400
    r = start([BASE, BASE + "/pricing"])
    assert r.status_code == 201
    job = db.query(Job).filter_by(scan_id=r.json()["id"], kind="speed").one()
    assert job.payload["options"]["pages"] == [BASE + "/", BASE + "/pricing"]


def test_picker_lists_saved_then_found_pages(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    c = client()
    setup_admin(c)
    app = _app(db, [("/", "Home"), ("/pricing", "")], scope_exclude="/admin")
    found = [
        ("/", "links"),
        ("/privacy", "links"),
        ("/admin", "sitemap"),
        ("/sitemap-2.xml", "sitemap"),
    ]
    found += [(f"/blog/post-{i:02d}", "sitemap") for i in range(30)] + [("/about", "links")]
    seen: dict[str, Any] = {}

    def fake(url: str, host: str, ports: list[int], **kw: Any) -> list[tuple[str, str]]:
        seen.update(kw)
        return sorted(found)

    monkeypatch.setattr("app.services.speed_pages.discover_pages", fake)
    d = c.get(f"/api/apps/{app.id}/speed/pages").json()
    urls = [p["url"] for p in d["pages"]]
    assert urls[:3] == [BASE + "/", BASE + "/pricing", BASE + "/about"]  # saved, then shallow
    assert (
        len(urls) == MAX_PAGES == d["max"] and d["total"] == 34
    )  # 2 saved, about, 30 posts, privacy
    assert BASE + "/admin" not in urls and d["out_of_scope"] == 1
    assert not any(u.endswith(".xml") for u in urls)
    assert [p["source"] for p in d["pages"][:3]] == ["saved", "saved", "links"]
    assert seen["timeout"] <= 5  # a short budget: the person is waiting
    # The legal page sorts last, so the cap cut it; with fewer pages it shows, marked.
    found[:] = [("/privacy", "links"), ("/about", "links")]
    d = c.get(f"/api/apps/{app.id}/speed/pages").json()
    legal = {p["url"]: p["legal"] for p in d["pages"]}
    assert legal == {
        BASE + "/": False,
        BASE + "/pricing": False,
        BASE + "/about": False,
        BASE + "/privacy": True,
    }


def _mock_google(slow_on: set[str]) -> respx.Route:
    lock = threading.Lock()

    def answer(req: httpx.Request) -> httpx.Response:
        with lock:
            url = req.url.params["url"]
        return httpx.Response(200, json=psi(0.4, 6000) if url in slow_on else psi(0.99, 1000))

    respx.post(CRUX_URL).mock(return_value=httpx.Response(404, json={}))
    return respx.get(PSI_URL).mock(side_effect=answer)


def _scan(c: Any, db: Session, app: App, **speed: Any) -> int:
    body: dict[str, Any] = {"app_id": app.id, "kinds": ["speed"]}
    if speed:
        body["options"] = {"speed": speed}
    scan_id = int(c.post("/api/scans", json=body).json()["id"])
    while run_one(db):
        pass
    return scan_id


@respx.mock
def test_without_a_list_saved_pages_run_and_legal_ones_are_skipped(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("worker.jobs.speed.check_url_resolved", lambda *_a, **_k: ["1.2.3.4"])
    c = client()
    setup_admin(c)
    c.put("/api/settings", json={"google_api_key": "AIzaFAKE"})
    app = _app(db, [("/", "Home"), ("/terms", ""), ("/pricing", "")])
    route = _mock_google(set())
    _scan(c, db, app, strategy="mobile")
    tested = {call.request.url.params["url"] for call in route.calls}
    assert tested == {BASE + "/", BASE + "/pricing"}
    assert route.call_count == 2 * 3  # two pages, median of three


@respx.mock
def test_picked_pages_run_and_issues_on_pages_left_out_stay_open(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("worker.jobs.speed.check_url_resolved", lambda *_a, **_k: ["1.2.3.4"])
    c = client()
    setup_admin(c)
    c.put("/api/settings", json={"google_api_key": "AIzaFAKE"})
    app = _app(db, [("/", "Home")])
    slow = {BASE + "/", BASE + "/blog"}
    route = _mock_google(slow)
    first = _scan(c, db, app, strategy="mobile", pages=[BASE + "/", BASE + "/blog"])
    assert {call.request.url.params["url"] for call in route.calls} == slow
    lcp = {f.location: f for f in db.query(Finding).filter_by(check_id="speed.lcp")}
    assert set(lcp) == slow

    # Next scan only the home page (now fast): its issue closes, /blog's stays open.
    slow.clear()
    _scan(c, db, app, strategy="mobile", pages=[BASE + "/"])
    db.expire_all()
    lcp = {f.location: f.status for f in db.query(Finding).filter_by(check_id="speed.lcp")}
    assert lcp == {BASE + "/": "fixed", BASE + "/blog": "open"}

    # The report of the first scan lists the pages it tested, with their scores.
    groups = c.get(f"/api/reports/{first}").json()["groups"]
    speed = next(g for g in groups if g["key"] == "speed")
    assert speed["pages"] == [
        {"url": BASE + "/", "scores": {"mobile": 40}},
        {"url": BASE + "/blog", "scores": {"mobile": 40}},
    ]
    # The Speed page shows the saved page and the page the newest test measured.
    data = c.get(f"/api/apps/{app.id}/speed").json()
    assert [p["url"] for p in data["pages"]] == [BASE + "/"]
    _scan(c, db, app, strategy="mobile", pages=[BASE + "/blog"])
    data = c.get(f"/api/apps/{app.id}/speed").json()
    assert [p["url"] for p in data["pages"]] == [BASE + "/", BASE + "/blog"]
