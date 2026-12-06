"""The site content watch, the parts the API and the worker share: which apps get a look (active
website apps; no previews, pending, paused or repo-only apps), when the last look was, and "This
change is ours": the page's baseline becomes what the last look saw, and the issue closes as
fixed by a person (the next look confirms it, or reopens it if the page changed again). The
"on a list of malware addresses" issue can't be accepted: the list decides that, not the page.

Uses: app.models, app.services.issue_status, worker.jobs.site_watch (compare, findings).
Used by: app.routes.issues, app.services.schedule_board, worker.jobs.site_watch.run.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from app.models import App, Finding, SiteWatch, SiteWatchPage
from app.services.issue_status import set_status
from worker.jobs.site_watch import compare
from worker.jobs.site_watch.findings import LISTED, NEW_SCRIPT_HOST, SOURCE


class AcceptRefused(ValueError):
    """The change can't be accepted; the message says why."""


def watched() -> Select[Any]:
    """The apps that get a look."""
    return select(App).where(App.status == "active", App.parent_id.is_(None), App.url.is_not(None))


def is_watched(app: App) -> bool:
    return bool(app.status == "active" and app.parent_id is None and app.url)


def last_look(db: Session) -> datetime | None:
    return db.scalar(select(func.max(SiteWatch.checked_at)))


def accept(db: Session, f: Finding) -> list[Finding]:
    """Make the change behind this issue the new baseline. Returns the issues it closed: this
    one, and the others on the same page (one baseline holds them all)."""
    if f.source != SOURCE:
        raise AcceptRefused("Only an issue of the site content watch has a baseline to change.")
    if f.check_id == LISTED:
        raise AcceptRefused("The address is on the list until the list takes it off.")
    if f.status != "open":
        raise AcceptRefused(f"Only an open issue can be accepted; this one is {f.status}.")
    pages = list(db.scalars(select(SiteWatchPage).where(SiteWatchPage.app_id == f.app_id)))
    if f.check_id == NEW_SCRIPT_HOST:
        # A script host is known for the whole app, so every page's baseline gets it.
        host = str((f.evidence or {}).get("host") or f.location)
        for page in pages:
            hosts = sorted({*(page.baseline.get("hosts") or []), host})
            page.baseline = {**page.baseline, "hosts": hosts}
        closed = [f]
    else:
        url = str((f.evidence or {}).get("page") or f.location.split("#", 1)[0])
        changed = next((p for p in pages if p.url == url), None)
        if changed is None or not changed.seen:
            raise AcceptRefused("That page hasn't been looked at since: nothing to accept yet.")
        changed.baseline = compare.accept(changed.baseline, changed.seen)
        same_page = select(Finding).where(
            Finding.app_id == f.app_id,
            Finding.source == SOURCE,
            Finding.status == "open",
            Finding.check_id.not_in((LISTED, NEW_SCRIPT_HOST)),
        )
        closed = [
            other
            for other in db.scalars(same_page)
            if other.id == f.id or (other.evidence or {}).get("page") == url
        ]
    for issue in closed:
        set_status(db, issue, "fixed")
    db.flush()
    return closed
