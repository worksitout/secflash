"""New subdomains: the attack surface check adds every name it found to the domain's list
(note_names), and a daily look (job new_names_check, light worker) asks certificate logs again for
each domain on a list, so a new name is told within a day without a full report. The daily look
asks crt.sh only, nothing is sent to the names, and it doesn't run while the New subdomain alert
is off. One alert per look lists every new name (app.services.domain_names_alert); the first look
at a domain stays quiet (app.services.domain_names). queue_due_new_names queues one domain per
pass, the one waiting longest. Domains with no open app (pending, paused, in Trash) get no look.
Uses: app.models, app.services (app_gate, alerts, domain_names, domain_names_alert),
worker.jobs (attack_surface for the root domain, surface_certs), worker.queue.
Used by: worker.jobs.attack_surface, worker.main, worker.light, worker.scheduling.
"""

import ipaddress
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, DomainName, Job, WatchedDomain
from app.services import app_gate
from app.services.alerts import enabled_kinds
from app.services.domain_names import ADDRESS, SUBFINDER, Seen, record
from app.services.domain_names_alert import KIND as ALERT_KIND
from app.services.domain_names_alert import tell
from worker.jobs import surface_certs
from worker.queue import enqueue

KIND = "new_names_check"
EVERY = timedelta(days=1)


def root_domain(host: str) -> str:
    from worker.jobs.attack_surface import _root_domain  # attack_surface imports this module

    return _root_domain(host)


def watchable(host: str | None) -> bool:
    """A host with a domain to watch: not an address, not a single label (localhost)."""
    if not host or "." not in host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return True
    return False


def app_for(db: Session, domain: str) -> App | None:
    """The app an alert about the domain belongs to: the oldest open app on it, the same one
    every time so a second look folds into the first alert."""
    for app in app_gate.watched_apps(db):
        if watchable(app.host) and root_domain(str(app.host)) == domain:
            return app
    return None


def note_names(
    db: Session,
    app: App,
    domain: str,
    certs: list[Seen] | None,
    found: set[str],
    *,
    now: datetime | None = None,
) -> list[DomainName]:
    """What one attack surface check found: crt.sh's names with their certificates (None when it
    didn't answer), subfinder's and the app's own address. Adds them to the list and tells the
    new ones."""
    if not watchable(app.host):
        return []
    by_cert = {s.host for s in certs or []}
    own = str(app.host).lower()
    seen = list(certs or [])
    seen += [Seen(h, ADDRESS if h == own else SUBFINDER) for h in sorted(found - by_cert)]
    new = record(db, domain, seen, certs_read=certs is not None, now=now)
    tell(db, domain, new, app_for(db, domain) or app, now)
    return new


def queue_due_new_names(db: Session, *, now: datetime | None = None) -> None:
    """Queue the daily look of the domain waiting longest, one at a time. Nothing while the alert
    is off: no request leaves for a list nobody is told about."""
    if ALERT_KIND not in enabled_kinds(db):
        return
    waiting = select(Job.id).where(Job.kind == KIND, Job.status.in_(("queued", "running")))
    if db.scalar(waiting.limit(1)) is not None:
        return
    due = (now or utcnow()) - EVERY
    domains = db.scalars(
        select(WatchedDomain.domain)
        .where(WatchedDomain.checked_at.is_(None) | (WatchedDomain.checked_at <= due))
        .order_by(WatchedDomain.checked_at.asc().nulls_first(), WatchedDomain.domain)
    )
    # Asked here and not only in the job: a domain with no open app would stay first in line.
    domain = next((d for d in domains if app_for(db, d) is not None), None)
    if domain is not None:
        enqueue(db, KIND, {"domain": domain}, max_attempts=1)
        db.commit()


def run_new_names_check(db: Session, job: Job, *, now: datetime | None = None) -> None:
    now = now or utcnow()
    domain = str(job.payload.get("domain") or "")
    state = db.get(WatchedDomain, domain)
    app = app_for(db, domain) if state is not None else None
    if state is None or app is None or ALERT_KIND not in enabled_kinds(db):
        return  # gone, closed or switched off since it was queued
    state.checked_at = now  # before the request: a crash waits a day, not 30 seconds
    db.commit()
    certs = surface_certs.fetch_certs(domain)
    if certs is None:
        return  # crt.sh didn't answer: nothing learnt, nothing told
    new = record(db, domain, certs, certs_read=True, now=now)
    tell(db, domain, new, app, now)
    db.commit()
