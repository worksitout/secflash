"""The alert for new threats: one per sync, listing what is new ("44 new advisories affect web-1,
3 exploited in the wild: linux, openssh"), for the threats that affect you and are exploited or
critical; the rest waits for the weekly digest. Each threat is alerted about once: a threat that
turns exploited later still gets into one alert, never a second. A single new threat keeps its
own wording. Delivery follows channel rules; when everything new is on one app the alert carries
that app, so its mute and rules apply. The two reasons switch on their own on the Alerts page
(exploited in the wild, critical); one that is off waits for the weekly digest.
Two more switches, off unless ticked, cover the rest (not exploited, not critical): a hole in a
library an app uses, and a hole in software on a server. Those alert in the sync that first finds
the hole in what you run, as a medium alert, and are not marked as alerted: old holes never come
in a flood when the switch goes on, and one that turns exploited later still gets its alert.
The message links to Monitoring, Threats (LINK), which has one row per package with the command.
Uses: app.models, app.services (alerts, alert_texts, alert_topics, threats).
Used by: worker.jobs.threats.run.
"""

from collections import Counter
from datetime import datetime

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.models import App, Threat, ThreatMatch
from app.services import alert_topics
from app.services.alert_texts import Texts, texts
from app.services.alerts import create_alert
from app.services.threats import AFFECTS, APP_SOURCES, fix_text, source_names

ALERT_KIND = "threat_affects_you"
NAMED = 3  # packages named in the title, the ones with the most new advisories first
LISTED = 5  # advisories named in the message, exploited first
PARTS = {"threat_exploited", "threat_critical", "threat_other", "threat_server"}
LINK = "/monitoring/threats"


def _due(db: Session, on: set[str], now: datetime) -> list[Threat]:
    affects = ThreatMatch.state == AFFECTS
    in_app = ThreatMatch.source_type.in_(APP_SOURCES)
    exploited = Threat.exploited.is_(True)
    critical = Threat.exploited.is_not(True) & (Threat.severity == "critical")
    # The rest, only in the sync that first found it in what you run: no match from before.
    seen_before = select(ThreatMatch.threat_id).where(affects, ThreatMatch.first_seen_at < now)
    other = Threat.exploited.is_not(True) & (Threat.severity != "critical")
    other = other & Threat.id.not_in(seen_before)
    library = other & Threat.id.in_(select(ThreatMatch.threat_id).where(affects, in_app))
    server = other & Threat.id.in_(select(ThreatMatch.threat_id).where(affects, ~in_app))
    parts = (
        ("threat_exploited", exploited),
        ("threat_critical", critical),
        ("threat_other", library),
        ("threat_server", server),
    )
    wanted = or_(*(clause for part, clause in parts if part in on))
    affected = select(ThreatMatch.threat_id).where(affects)
    query = select(Threat).where(Threat.alerted_at.is_(None), Threat.id.in_(affected), wanted)
    return sorted(
        db.scalars(query), key=lambda t: (not t.exploited, t.severity != "critical", t.id)
    )


def _urgent(threat: Threat) -> bool:
    return bool(threat.exploited) or threat.severity == "critical"


def _one_app(db: Session, matches: list[ThreatMatch]) -> App | None:
    """The app, when the threats touch exactly one and nothing else."""
    sources = {(m.source_type in APP_SOURCES, m.source_id) for m in matches}
    if len(sources) != 1:
        return None
    is_app, source_id = next(iter(sources))
    return db.get(App, source_id) if is_app else None


def _where(db: Session, matches: list[ThreatMatch]) -> str:
    names = source_names(db, matches)
    if len(names) == 1:
        return names[0]
    return f"{len(names)} apps and servers" if names else "what you run"


def _single(
    db: Session, words: Texts, threat: Threat, matches: list[ThreatMatch]
) -> tuple[str, str]:
    first = matches[0]
    # Its own wording for an ordinary hole: if it turns exploited later, that alert must not be
    # folded into this one as a repeat (same title within a day).
    return words.render(
        ALERT_KIND,
        "one_urgent" if _urgent(threat) else "one_other",
        where=", ".join(source_names(db, matches)),
        package=first.name,
        version=first.version,
        advisory=threat.ref,
        exploited="Exploited in the wild." if threat.exploited else "",
        advisory_title=threat.title,
        fix=fix_text(threat.kind, first),
    )


def _many(
    db: Session, words: Texts, due: list[Threat], matches: dict[int, list[ThreatMatch]]
) -> tuple[str, str]:
    every = [m for t in due for m in matches[t.id]]
    exploited = sum(1 for t in due if t.exploited)
    packages = Counter(name for t in due for name in {m.name for m in matches[t.id]})
    named = [name for name, _ in packages.most_common(NAMED)]
    more = len(packages) - len(named)
    listed = [f"{t.ref} ({matches[t.id][0].name})" for t in due[:LISTED]]
    rest = len(due) - len(listed)
    # "holes" when none is exploited or critical, so a later urgent alert never folds into it.
    variant = "many_other"
    if exploited:
        variant = "many_exploited"
    elif any(_urgent(t) for t in due):
        variant = "many_critical"
    return words.render(
        ALERT_KIND,
        variant,
        count=len(due),
        where=_where(db, every),
        exploited_count=exploited,
        packages=", ".join(named) + (f" and {more} more" if more > 0 else ""),
        advisories=", ".join(listed) + (f" and {rest} more" if rest > 0 else ""),
    )


def send_alerts(db: Session, now: datetime) -> int:
    """One alert for everything new this sync. Returns how many threats it covers."""
    on = alert_topics.topics_on(db) & PARTS
    if not on:
        return 0
    due = _due(db, on, now)
    if not due:
        return 0
    matches: dict[int, list[ThreatMatch]] = {t.id: [] for t in due}
    for m in db.scalars(
        select(ThreatMatch)
        .where(ThreatMatch.threat_id.in_(matches), ThreatMatch.state == AFFECTS)
        .order_by(ThreatMatch.id)
    ):
        matches[m.threat_id].append(m)
    every = [m for t in due for m in matches[t.id]]
    words = texts(db)
    title, message = (
        _single(db, words, due[0], matches[due[0].id])
        if len(due) == 1
        else _many(db, words, due, matches)
    )
    severity = "critical" if any(_urgent(t) for t in due) else "medium"
    create_alert(
        db, ALERT_KIND, title, message, app=_one_app(db, every), severity=severity, link=LINK
    )
    for threat in due:
        if _urgent(threat):
            threat.alerted_at = now
    db.flush()
    return len(due)
