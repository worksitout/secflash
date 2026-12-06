"""The list of names seen under each domain, and what makes a name new. The first look at a
domain (until certificate logs answer once) builds the list quietly: no alert on day one. After
that a name that isn't on the list is new when it came from subfinder or the app's address, or
when its certificate was logged since the last look that read certificate logs (CERT_SLACK
earlier, for the logs' delay). A name certificate logs only now show with an old certificate is
added quietly: a cut-off list or a crt.sh hiccup hid it before, it didn't appear. A known name with
a renewed certificate is not news. A name stays on the list for good, so it is new only once.
Uses: app.models (DomainName, WatchedDomain, App), app.db.
Used by: worker.jobs (attack_surface, new_names, surface_certs), app.services (inventory_lists,
domain_names_alert).
"""

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import DomainName, WatchedDomain

CERTIFICATE = "certificate"
SUBFINDER = "subfinder"
ADDRESS = "address"
# Certificate logs reach crt.sh up to a day or two late.
CERT_SLACK = timedelta(days=3)
# A name stays marked New on the Domains list this long after it was first seen.
NEW_FOR = timedelta(days=30)
# Names kept per domain; more wait for a later look.
MAX_PER_DOMAIN = 5000


@dataclass(frozen=True)
class Seen:
    """One name a look found, and how."""

    host: str
    source: str
    cert_logged_at: datetime | None = None
    cert_issuer: str = ""
    wildcard: bool = False


def _merge(seen: list[Seen], domain: str) -> dict[str, Seen]:
    """One per host under the domain; a certificate beats no certificate, the newer one wins."""
    suffix = "." + domain
    out: dict[str, Seen] = {}
    for s in seen:
        host = s.host.strip().lower().rstrip(".")
        if not host or not (host == domain or host.endswith(suffix)):
            continue
        was = out.get(host)
        if was is None:
            out[host] = Seen(host, s.source, s.cert_logged_at, s.cert_issuer, s.wildcard)
            continue
        newer = s.cert_logged_at is not None and (
            was.cert_logged_at is None or s.cert_logged_at > was.cert_logged_at
        )
        keep = s if newer else was
        out[host] = Seen(
            host, keep.source, keep.cert_logged_at, keep.cert_issuer, was.wildcard or s.wildcard
        )
    return out


def record(
    db: Session,
    domain: str,
    seen: list[Seen],
    *,
    certs_read: bool,
    now: datetime | None = None,
) -> list[DomainName]:
    """Add what a look found to the domain's list and return the names that are new (as rows,
    not yet reported). certs_read: certificate logs answered in this look."""
    now = now or utcnow()
    state = db.get(WatchedDomain, domain)
    if state is None:
        state = WatchedDomain(domain=domain, created_at=now)
        db.add(state)
        db.flush()
    first_list = state.certs_read_at is None
    since = (state.certs_read_at or now) - CERT_SLACK
    known = {
        row.host: row for row in db.scalars(select(DomainName).where(DomainName.domain == domain))
    }
    new: list[DomainName] = []
    for host, s in sorted(_merge(seen, domain).items()):
        row = known.get(host)
        if row is not None:
            row.last_seen_at = now
            row.wildcard = row.wildcard or s.wildcard
            if s.cert_logged_at and (
                row.cert_logged_at is None or s.cert_logged_at > row.cert_logged_at
            ):
                row.cert_logged_at, row.cert_issuer = s.cert_logged_at, s.cert_issuer
            continue
        if len(known) >= MAX_PER_DOMAIN:
            continue
        if s.source == CERTIFICATE:
            news = s.cert_logged_at is not None and s.cert_logged_at >= since
        else:
            news = True
        row = DomainName(
            domain=domain,
            host=host,
            wildcard=s.wildcard,
            source=s.source,
            first_seen_at=now,
            last_seen_at=now,
            cert_logged_at=s.cert_logged_at,
            cert_issuer=s.cert_issuer[:200],
            is_new=news and not first_list,
        )
        db.add(row)
        known[host] = row
        if row.is_new:
            new.append(row)
    state.checked_at = now
    if certs_read:
        state.certs_read_at = now
    db.flush()
    return new


@dataclass(frozen=True)
class FirstSeen:
    at: datetime
    new: bool


def first_seen(db: Session, domain: str, now: datetime | None = None) -> dict[str, FirstSeen]:
    """Host to when SecFlash first saw it, and whether it is marked New (arrived after the first
    list, within NEW_FOR)."""
    if not domain:
        return {}
    now = now or utcnow()
    rows = db.execute(
        select(DomainName.host, DomainName.first_seen_at, DomainName.is_new).where(
            DomainName.domain == domain
        )
    )
    return {host: FirstSeen(at, bool(is_new) and now - at <= NEW_FOR) for host, at, is_new in rows}
