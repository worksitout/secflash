"""The two extra visits that measure consent: one fresh browser that says no to the consent
banner, one that says yes, each then loading a few key pages and recording what leaves for other
companies. Without a banner nothing is clicked and the result says so. Only the banner's button
is clicked (worker.jobs.data_map.consent); pages are loaded with GET like the page visit does.
Capped at CONSENT_PAGES pages per visit so a large app's scan doesn't grow with it.
Uses: playwright, worker.jobs.guarded_browser, worker.jobs.data_map (analyse, capture, consent).
Used by: worker.jobs.page_visit.
"""

import contextlib
from dataclasses import dataclass, field
from typing import Any

from playwright.sync_api import BrowserContext, Page
from playwright.sync_api import Error as PlaywrightError

from core.request_header import ScopedHeader
from core.targets import TargetBlocked
from worker.jobs.data_map import consent
from worker.jobs.data_map.analyse import Sighting, analyse
from worker.jobs.data_map.capture import Capture
from worker.jobs.data_map.known import Known
from worker.jobs.guarded_browser import Guard, block_web_sockets, guarded_context

CONSENT_PAGES = 3  # the first key pages in scope; the first is where the banner is looked for
LOAD_TIMEOUT_MS = 20_000
IDLE_MS = 5_000
PHASE_OF = {"no": "after_no", "yes": "after_yes"}


@dataclass
class ConsentResult:
    """What the consent visits found. `consent` is stored as it is."""

    consent: dict[str, Any]
    sightings: list[Sighting] = field(default_factory=list)
    host_ips: dict[str, str] = field(default_factory=dict)
    skipped: int = 0


def _load(page: Page, url: str) -> None:
    page.goto(url, wait_until="load", timeout=LOAD_TIMEOUT_MS)
    with contextlib.suppress(PlaywrightError):
        page.wait_for_load_state("networkidle", timeout=IDLE_MS)


def _one_visit(
    context: BrowserContext,
    choice: str,
    pages: list[str],
    app_host: str,
    known: list[Known],
    selectors: tuple[str, str],
    out: ConsentResult,
) -> bool:
    """Says `choice` on the first page, then loads the pages. False when there was no button."""
    page = context.new_page()
    block_web_sockets(page)
    capture = Capture(context, page, app_host)
    _load(page, pages[0])
    banner = consent.find_banner(page, *selectors)
    found = out.consent
    if banner is None:
        return False
    found.update(banner="found", how=banner.how, tool=banner.tool)
    tcf = consent.tcf(page)
    if tcf is not None:
        found["tcf"] = tcf
    button = banner.reject if choice == "no" else banner.accept
    if button is None:
        return False
    capture.reset()  # what was sent before the click belongs to the untouched visit
    if not consent.click(page, button):
        return False
    found[f"said_{choice}"] = True
    for i, url in enumerate(pages):
        if i:
            capture.reset()
        _load(page, url)
        out.sightings += analyse(
            capture.sent(),
            page_url=url,
            phase=PHASE_OF[choice],
            app_host=app_host,
            known=known,
            cookies=context.cookies(),
        )
    out.skipped += capture.skipped
    return True


def consent_visits(
    page_urls: list[str],
    app_host: str,
    allowed_ports: list[int],
    header: ScopedHeader | None,
    known: list[Known],
    selectors: tuple[str, str] = ("", ""),
) -> ConsentResult:
    """Says no, then (in a fresh browser) yes. selectors: the app's own reject and accept button
    selectors, each "" when not set."""
    pages = page_urls[:CONSENT_PAGES]
    out = ConsentResult(
        {
            "banner": "none",
            "how": "",
            "tool": "",
            "said_no": False,
            "said_yes": False,
            "pages": pages,
        }
    )
    for choice in ("no", "yes"):
        guard = Guard(allowed_ports, header)
        try:
            with guarded_context(guard) as context:
                _one_visit(context, choice, pages, app_host, known, selectors, out)
        except (PlaywrightError, TargetBlocked) as exc:
            out.consent["error"] = str(exc).splitlines()[0][:300]
        out.host_ips.update(guard.ips)
        if out.consent["banner"] == "none":
            break  # nothing to click: the second browser would find the same
    return out
