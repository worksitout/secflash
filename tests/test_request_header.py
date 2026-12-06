"""Tests for the custom request header per app: the name rules, saving it (admins only, the value
encrypted and never returned or logged), copying it to a duplicate and a preview, and sending it
only to the app's own origin: the guarded client (also across a redirect to another host, against
the fake test site), Nuclei's -H, ZAP's replacer rule, the load test's environment, and the value
taken out of anything stored (findings and HAR-like header lists).

Uses: tests.helpers, tests.site (FakeSite), app.models, core (request_header, targets), worker.
Used by: pytest.
"""

import json
import re
from typing import Any

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, Event, Finding
from app.security.crypto import decrypt
from core.findings import Category, FindingIn, Severity
from core.request_header import (
    HeaderInvalid,
    ScopedHeader,
    check_name,
    check_value,
    origin_of,
    redact,
    strip,
)
from core.targets import guarded_client
from tests.helpers import client, invite_user, setup_admin
from tests.site.server import FakeSite
from worker.jobs.app_header import header_for
from worker.jobs.base import JobContext
from worker.jobs.load_test import header_env, locustfile
from worker.jobs.save import save
from worker.jobs.security.nuclei import nuclei_command
from worker.jobs.zap import build_plan

NAME = "x-vercel-protection-bypass"
SECRET = "sEcReT-bypass-0123456789"


@pytest.mark.parametrize("name", [NAME, "X-Api-Key", "x_custom.1"])
def test_good_names(name: str) -> None:
    assert check_name(f" {name} ") == name


@pytest.mark.parametrize(
    "name",
    [
        "",
        "Host",
        "cookie",
        "Authorization",
        "Content-Length",
        "Sec-Fetch-Mode",
        "Proxy-Authorization",
        "x y",
        "x:y",
        "x\nInjected: 1",
        "a" * 129,
    ],
)
def test_bad_names(name: str) -> None:
    with pytest.raises(HeaderInvalid):
        check_name(name)


def test_values_are_one_line() -> None:
    assert check_value(" abc ") == "abc"
    for bad in ("", "a\r\nX-Evil: 1", "a\x00b"):
        with pytest.raises(HeaderInvalid):
            check_value(bad)


def test_scope_is_the_exact_origin() -> None:
    h = ScopedHeader(NAME, SECRET, "https://shop-pr-1.vercel.app")
    assert SECRET not in repr(h)
    assert h.applies("https://shop-pr-1.vercel.app/a?b=1")
    assert h.applies("https://SHOP-pr-1.vercel.app:443/")
    for other in (
        "http://shop-pr-1.vercel.app/",  # another scheme
        "https://shop-pr-1.vercel.app:8443/",  # another port
        "https://shop-pr-1.vercel.app.evil.test/",
        "https://evil.test/?u=https://shop-pr-1.vercel.app",
        "https://other.vercel.app/",
    ):
        assert not h.applies(other), other
    req = httpx.Request("GET", "https://other.vercel.app/", headers={NAME: SECRET})
    h.apply(req)  # a hop carrying it from the previous request loses it
    assert NAME not in req.headers
    req = httpx.Request("GET", "https://shop-pr-1.vercel.app/x")
    h.apply(req)
    assert req.headers[NAME] == SECRET
    assert origin_of("HTTP://A.example:80/x") == "http://a.example"


def test_stored_headers_and_text_lose_it() -> None:
    kept = strip(
        {"Authorization": "b", "Cookie": "c", "Set-Cookie": "d", NAME.upper(): SECRET, "X": "1"},
        [NAME],
    )
    assert kept == {"X": "1"}
    assert redact({"a": [f"x{SECRET}y", 3], "b": (SECRET,)}, SECRET) == {
        "a": ["x[hidden]y", 3],
        "b": ("[hidden]",),
    }
    assert redact("x", None) == "x"


def test_guarded_client_sends_it_only_to_the_apps_origin(allow_local: None) -> None:
    with FakeSite("bad") as app_site, FakeSite("bad") as other:
        other_url = other.url.replace("127.0.0.1", "localhost")
        h = ScopedHeader(NAME, SECRET, app_site.url)
        with guarded_client([], scoped_header=h) as c:
            own = c.get(app_site.url + "/echo-headers").json()
            assert own[NAME] == SECRET
            # A redirect away from the app's origin: the next hop goes without it.
            away = c.get(f"{app_site.url}/away?to={other_url}/echo-headers")
            assert str(away.url).startswith(other_url)
            assert NAME not in away.json()
            assert NAME not in c.get(other_url + "/echo-headers").json()


def _app(db: Session, admin: Any, url: str = "https://shop.example") -> int:
    return int(admin.post("/api/apps", json={"url": url}).json()["id"])


def test_saving_it_is_admin_only_and_never_shows_the_value(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    app_id = _app(db, admin)
    body = {"custom_header_name": NAME, "custom_header_value": SECRET}
    assert member.patch(f"/api/apps/{app_id}", json=body).status_code == 403
    r = admin.patch(f"/api/apps/{app_id}", json=body)
    assert r.status_code == 200, r.text
    assert r.json()["custom_header_name"] == NAME and r.json()["custom_header_set"] is True
    for text in (r.text, admin.get(f"/api/apps/{app_id}").text, admin.get("/api/apps").text):
        assert SECRET not in text and "custom_header_value" not in text
    db.expire_all()
    app = db.get(App, app_id)
    assert app is not None and app.custom_header_value_enc
    assert (
        SECRET not in app.custom_header_value_enc and decrypt(app.custom_header_value_enc) == SECRET
    )
    # Never logged: the event names the header only.
    for e in db.scalars(select(Event)):
        assert SECRET not in e.message and SECRET not in str(e.data)
    # Renaming keeps the value; a bad name is refused; an empty name clears both.
    r = admin.patch(f"/api/apps/{app_id}", json={"custom_header_name": "X-Bypass"})
    assert r.status_code == 200 and r.json()["custom_header_set"]
    assert (
        admin.patch(f"/api/apps/{app_id}", json={"custom_header_name": "Host"}).status_code == 422
    )
    r = admin.patch(f"/api/apps/{app_id}", json={"custom_header_name": ""})
    assert r.json()["custom_header_name"] is None and not r.json()["custom_header_set"]
    # A name without any stored value needs one.
    r = admin.patch(f"/api/apps/{app_id}", json={"custom_header_name": NAME})
    assert r.status_code == 422


def test_it_is_copied_to_a_duplicate_and_a_preview(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    app_id = _app(db, admin)
    admin.patch(
        f"/api/apps/{app_id}",
        json={
            "custom_header_name": NAME,
            "custom_header_value": SECRET,
            "preview_patterns": ["shop-*.vercel.app"],
        },
    )
    dup = admin.post(f"/api/apps/{app_id}/duplicate", json={"url": "https://b.example"}).json()
    prev = admin.post(
        f"/api/apps/{app_id}/previews", json={"url": "https://shop-pr-4.vercel.app"}
    ).json()
    assert dup["custom_header_set"] and prev["custom_header_set"]
    db.expire_all()
    for copy_id, origin in ((dup["id"], "https://b.example"), (prev["id"], prev["url"])):
        copy = db.get(App, copy_id)
        assert copy is not None
        h = header_for(copy)
        # The same value, scoped to the copy's own origin, not the original's.
        assert h is not None and h.value == SECRET and h.applies(origin + "/")
        assert not h.applies("https://shop.example/")


def test_tools_get_it_only_for_the_apps_origin() -> None:
    h = ScopedHeader(NAME, SECRET, "https://shop.example")
    cmd = nuclei_command("https://shop.example", "/t", "/o", h)
    assert cmd[cmd.index("-H") + 1] == f"{NAME}: {SECRET}" and "-fhr" in cmd
    assert "-H" not in nuclei_command("https://other.example", "/t", "/o", h)
    plan = build_plan(
        "https://shop.example",
        "shop.example",
        mode="baseline",
        proxy_host="worker",
        proxy_port=1,
        report_path="/r.json",
        custom_header=(NAME, SECRET),
    )
    rules = next(j for j in plan["jobs"] if j["type"] == "replacer")["rules"]
    rule = next(r for r in rules if r["matchString"] == NAME)
    url = re.compile(rule["url"])
    assert url.fullmatch("https://shop.example/a?b") and url.fullmatch("https://shop.example")
    assert not url.match("https://shop.example.evil.test/")
    assert not url.match("https://other.example/?u=https://shop.example")
    env = header_env(h)
    assert env == {
        "SF_HDR_NAME": NAME,
        "SF_HDR_VALUE": SECRET,
        "SF_HDR_ORIGIN": "https://shop.example",
    }
    assert header_env(None) == {}
    # The locustfile never holds the value; it reads it from the environment.
    from pathlib import Path

    assert SECRET not in locustfile(["/"], Path("out.json"))


def test_an_echoed_value_is_hidden_before_it_is_stored(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    app_id = _app(db, admin)
    admin.patch(
        f"/api/apps/{app_id}", json={"custom_header_name": NAME, "custom_header_value": SECRET}
    )
    db.expire_all()
    app = db.get(App, app_id)
    assert app is not None
    finding = FindingIn(
        check_id="headers.reflected",
        category=Category.security,
        severity=Severity.info,
        title="Reflected header",
        location="https://shop.example/",
        summary=f"The page echoed {SECRET}",
        evidence={"headers": {NAME: SECRET}},
    )
    save(JobContext(db=db, job=None, app=app, scan=None), "headers", [finding], {"raw": SECRET})  # type: ignore[arg-type]
    db.commit()
    stored = db.scalars(select(Finding).where(Finding.app_id == app_id)).one()
    assert SECRET not in stored.summary and SECRET not in str(stored.evidence)
    assert "[hidden]" in stored.summary


class _Route:
    def __init__(self) -> None:
        self.done: tuple[str, dict[str, Any]] | None = None

    def continue_(self) -> None:
        self.done = ("continue", {})

    def abort(self, reason: str) -> None:
        self.done = ("abort", {"reason": reason})

    def fulfill(self, **kw: Any) -> None:
        self.done = ("fulfill", kw)


class _Request:
    def __init__(self, url: str) -> None:
        self.url = url
        self.method = "GET"
        self.post_data_buffer = None

    def all_headers(self) -> dict[str, str]:
        return {"accept": "*/*", "cookie": "s=1", "host": "ignored"}


def test_page_visit_sends_it_only_to_the_apps_origin(allow_local: None) -> None:
    """Chromium's requests to the app's origin are made by the guarded client with the header and
    handed back; Playwright's own header override (which follows redirects anywhere) is never
    used, and requests to other hosts go on untouched, without it."""
    pytest.importorskip("playwright")
    from worker.jobs.page_visit import Guard

    with FakeSite("bad") as app_site, FakeSite("bad") as other:
        other_url = other.url.replace("127.0.0.1", "localhost")
        guard = Guard([], ScopedHeader(NAME, SECRET, app_site.url))
        route = _Route()
        guard.route(route, _Request(app_site.url + "/echo-headers"))  # type: ignore[arg-type]
        assert route.done is not None and route.done[0] == "fulfill"
        got = json.loads(route.done[1]["body"])
        assert got[NAME] == SECRET and got["cookie"] == "s=1"
        # A redirect off the app's origin comes back as the redirect: Chromium follows it itself.
        route = _Route()
        away = _Request(f"{app_site.url}/away?to={other_url}/echo-headers")
        guard.route(route, away)  # type: ignore[arg-type]
        assert route.done is not None and route.done[1]["status"] == 302
        assert route.done[1]["headers"]["location"].startswith(other_url)
        route = _Route()
        guard.route(route, _Request(other_url + "/echo-headers"))  # type: ignore[arg-type]
        assert route.done == ("continue", {})
