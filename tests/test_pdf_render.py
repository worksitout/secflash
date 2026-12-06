"""Tests for how the worker drives Chromium to make a PDF, with Playwright replaced by a stand-in
(no browser starts): the browser is told to send everything but SecFlash's own host and port to a
dead proxy, the route filter lets only that origin (and data: URLs) through, service workers are
blocked, the token is only in the address's #part, the paper size is passed on, the browser is
always closed, and a page that reports an error, moved away or made too big a file fails plainly.

Uses: worker.jobs.pdf_render, core.own_origin. Used by: pytest.
"""

from typing import Any

import pytest

from core.own_origin import parse
from worker.jobs import pdf_render
from worker.jobs.pdf_render import RenderFailed, render_pdf

OWN = parse("http://web")


class FakeRoute:
    def __init__(self) -> None:
        self.did = ""

    def continue_(self) -> None:
        self.did = "continue"

    def abort(self, reason: str) -> None:
        self.did = f"abort:{reason}"


class FakeRequest:
    def __init__(self, url: str) -> None:
        self.url = url


class Fake:
    """Stands in for sync_playwright(), the browser, its context, the page and <html>."""

    def __init__(
        self, *, state: str = "ready", error: str | None = None, pdf: bytes = b"%PDF"
    ) -> None:
        self.state, self.error, self.pdf_bytes = state, error, pdf
        self.calls: dict[str, Any] = {}
        self.closed = False
        self.url = ""
        self.chromium = self

    def __enter__(self) -> "Fake":
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def launch(self, **kwargs: Any) -> "Fake":
        self.calls["launch"] = kwargs
        return self

    def new_context(self, **kwargs: Any) -> "Fake":
        self.calls["context"] = kwargs
        return self

    def route(self, pattern: str, handler: Any) -> None:
        self.calls["route"] = (pattern, handler)

    def new_page(self) -> "Fake":
        return self

    def route_web_socket(self, pattern: str, handler: Any) -> None:
        self.calls["ws"] = pattern

    def emulate_media(self, **kwargs: Any) -> None:
        self.calls["media"] = kwargs

    def goto(self, url: str, **kwargs: Any) -> None:
        self.calls["goto"] = url
        self.url = self.url or url

    def wait_for_selector(self, selector: str, **kwargs: Any) -> None:
        self.calls["wait"] = selector

    def locator(self, selector: str) -> "Fake":
        return self

    def get_attribute(self, name: str) -> str | None:
        return self.state if name == "data-render" else self.error

    def pdf(self, **kwargs: Any) -> bytes:
        self.calls["pdf"] = kwargs
        return self.pdf_bytes

    def close(self) -> None:
        self.closed = True


def _with(monkeypatch: pytest.MonkeyPatch, fake: Fake) -> Fake:
    monkeypatch.setattr(pdf_render, "sync_playwright", lambda: fake)
    return fake


def test_the_browser_is_pinned_to_secflash_itself(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _with(monkeypatch, Fake())
    assert render_pdf("tok-123", "letter", OWN) == b"%PDF"
    # Everything but the one host and port goes to a proxy where nothing listens.
    proxy = fake.calls["launch"]["proxy"]
    assert proxy == {"server": pdf_render.DEAD_PROXY, "bypass": "<-loopback>,web:80"}
    assert fake.calls["context"]["service_workers"] == "block"
    assert fake.calls["ws"] == "**"
    # The token is in the #part only, which a browser never sends.
    assert fake.calls["goto"] == "http://web:80/render/report#tok-123"
    assert fake.calls["media"] == {"media": "print"}
    assert fake.calls["pdf"]["format"] == "Letter"
    assert fake.closed
    pattern, only_own = fake.calls["route"]
    assert pattern == "**/*"
    verdicts = {}
    for url in (
        "http://web/assets/index.js",
        "http://web:80/api/render/report",
        "data:image/png;base64,AAAA",
        "https://web/assets/index.js",
        "http://web:8000/",
        "http://api:8000/api/settings",
        "http://169.254.169.254/latest/meta-data",
        "https://fonts.googleapis.com/css",
        "http://web.evil.example/",
        "http://user@web/",
    ):
        route = FakeRoute()
        only_own(route, FakeRequest(url))
        verdicts[url] = route.did
    allowed = [u for u, did in verdicts.items() if did == "continue"]
    assert allowed == [
        "http://web/assets/index.js",
        "http://web:80/api/render/report",
        "data:image/png;base64,AAAA",
    ]
    assert all(did == "abort:blockedbyclient" for u, did in verdicts.items() if u not in allowed)


def test_a_page_that_reports_an_error_fails_with_its_reason(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _with(monkeypatch, Fake(state="error", error="not found"))
    with pytest.raises(RenderFailed, match="not found"):
        render_pdf("tok", "a4", OWN)
    assert fake.closed and "pdf" not in fake.calls


def test_a_page_that_moved_to_another_address_is_never_printed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _with(monkeypatch, Fake())
    fake.url = "http://evil.example/render/report"
    with pytest.raises(RenderFailed, match="another address"):
        render_pdf("tok", "a4", OWN)
    assert fake.closed and "pdf" not in fake.calls


def test_a_file_that_is_too_large_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pdf_render, "MAX_BYTES", 10)
    _with(monkeypatch, Fake(pdf=b"x" * 11))
    with pytest.raises(RenderFailed, match="too large"):
        render_pdf("tok", "a4", OWN)


def test_an_unknown_paper_falls_back_to_a4(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _with(monkeypatch, Fake())
    render_pdf("tok", "a3", OWN)
    assert fake.calls["pdf"]["format"] == "A4"
