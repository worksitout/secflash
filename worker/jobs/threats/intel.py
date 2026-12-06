"""What the exploit data adds to threats. A KEV entry from the last 30 days with no package data
becomes a threat: May affect you on a product name match, else Watching. Then every threat gets its
exploited mark and EPSS score. A missing file changes nothing: old marks stay. CISA's Vulnrichment
notes are asked for the CVEs of threats that match a package you use, for the scans to read.
Uses: httpx, app.models, worker.jobs.security (exploit_data, vulnrichment),
worker.jobs.threats.match. Used by: worker.jobs.threats.run.
"""

from datetime import datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session, defer

from app.models import Threat, ThreatMatch
from app.services.threats import MAY_AFFECT, OPEN
from worker.jobs.security import exploit_data, vulnrichment
from worker.jobs.threats.match import Hit, Matcher

NEWS_WINDOW = timedelta(days=30)


def _recent_entries(now: datetime) -> dict[str, dict[str, Any]]:
    try:
        catalogue = exploit_data.parse_kev(exploit_data.kev_path().read_bytes())
    except (OSError, ValueError):
        return {}
    since = (now - NEWS_WINDOW).date().isoformat()
    return {c: v for c, v in catalogue.items() if str(v.get("dateAdded") or "") >= since}


def _title(cve: str, entry: dict[str, Any]) -> str:
    return str(entry.get("vulnerabilityName") or entry.get("product") or cve)[:300]


def sync_kev(matcher: Matcher, now: datetime, *, quiet: bool = False) -> None:
    """Threats for the recent KEV entries. One already known through its CVE just gets marked
    (apply_scores), and one with package data keeps the exact matches it has."""
    db = matcher.db
    for cve, entry in _recent_entries(now).items():
        threat = matcher.find((cve,))
        if threat is None:
            threat = Threat(
                ref=cve,
                cves=[cve],
                aliases=[],
                packages=[],
                kind="product",
                title=_title(cve, entry),
                severity="high",
                serious=True,
                first_seen_at=now,
                alerted_at=now if quiet else None,
            )
            db.add(threat)
            db.flush()
            matcher.index[cve] = threat.id
        if threat.kind == "product":
            rows = matcher.stack.product(str(entry.get("product") or ""))
            matcher.sync_matches(threat, [Hit(r, MAY_AFFECT) for r in rows])
    db.flush()


def apply_scores(db: Session) -> None:
    """Exploited and EPSS on every threat. The EPSS file is read as a stream (about 300,000
    rows), keeping only the CVEs asked for."""
    # Only the CVE list and the score columns are read: the packages and aliases JSON (hundreds of
    # megabytes across a server's kernel advisories) stays in the database.
    light = (defer(Threat.packages, raiseload=True), defer(Threat.aliases, raiseload=True))
    threats = list(db.scalars(select(Threat).options(*light)))
    data = exploit_data.load({c for t in threats for c in t.cves})
    exploited = {e["cve"]: e for e in data.exploited(data.kev)}
    for threat in threats:
        hits = [exploited[c] for c in threat.cves if c in exploited]
        if data.has_kev and hits:
            threat.exploited = True
            threat.exploited_on = min(str(h["added"] or "") for h in hits)[:10] or None
        scores = [data.epss[c][0] for c in threat.cves if c in data.epss]
        if scores:
            threat.epss = max(scores)
    db.flush()


def matched_cves(db: Session) -> set[str]:
    """The CVEs of threats that match a package you use (affects or may affect)."""
    ids = select(ThreatMatch.threat_id).where(ThreatMatch.state.in_(OPEN))
    rows = db.scalars(select(Threat.cves).where(Threat.id.in_(ids)))
    return exploit_data.cves_of(c for cves in rows for c in cves or [])


NOTES_PER_SYNC = 100  # with 20 s at most: the hourly work stays near its 2 minutes
NOTES_BUDGET = 20.0


def refresh_notes(db: Session, client: httpx.Client) -> int:
    """CISA's Vulnrichment notes for those CVEs, missing or a week old (vulnrichment.refresh),
    a hundred at most per sync. Returns how many files were asked for."""
    cves = matched_cves(db)
    return vulnrichment.refresh(cves, client=client, limit=NOTES_PER_SYNC, budget=NOTES_BUDGET)
