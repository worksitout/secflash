"""The new_subdomain alert: one per look, listing every new name together. Plain names get a line
each (with the certificate that showed them); wildcard names share one line; many names under one
parent, or names that look machine-made (a1b2c3d4.edge.shop.example), are one line with a count.
The title stays the same for a domain, so a second look within a day folds into the first alert
(app.services.alerts) and its message then lists every name told that day. A name is told once.
Uses: app.models, app.services (alerts, alert_texts).
Used by: worker.jobs (attack_surface, new_names).
"""

import re
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Alert, App, DomainName
from app.services.alert_texts import render
from app.services.alerts import _same_alert, create_alert, enabled_kinds
from app.services.domain_names import SUBFINDER

KIND = "new_subdomain"
SEVERITY = "medium"
# This many new names under one parent (not the domain itself) are one line.
GROUP_AT = 5
# Plain names listed one per line before "and N more".
MAX_LINES = 15
_HEX = re.compile(r"[0-9a-f]{8,}")


def looks_generated(label: str) -> bool:
    """A first label a machine made: a long hex run with digits in it, or four digits or more
    (pr-1234, ip-10-0-1-23)."""
    label = label.lower()
    if len(label) < 6:
        return False
    digits = sum(c.isdigit() for c in label)
    if _HEX.fullmatch(label) and 0 < digits < len(label):
        return True
    return digits >= 4


def _how(row: DomainName) -> str:
    if row.source == SUBFINDER:
        return "found by subfinder"
    if row.cert_logged_at is None:
        return "this app's address"
    by = f" by {row.cert_issuer}" if row.cert_issuer else ""
    return f"certificate issued {row.cert_logged_at.date().isoformat()}{by}"


def lines(rows: list[DomainName], domain: str) -> list[str]:
    """The message lines: plain names first, then the summed-up groups, then the wildcards."""
    wild = sorted(r.host for r in rows if r.wildcard)
    groups: dict[str, list[DomainName]] = {}
    for r in sorted((r for r in rows if not r.wildcard), key=lambda r: r.host):
        groups.setdefault(r.host.split(".", 1)[1] if "." in r.host else "", []).append(r)
    plain: list[DomainName] = []
    summed: list[str] = []
    for parent, found in groups.items():
        made = [r for r in found if looks_generated(r.host.split(".", 1)[0])]
        if len(made) >= 2:
            summed.append(
                f"{len(made)} names under {parent} that look generated, such as {made[0].host}"
            )
            found = [r for r in found if r not in made]
        elif parent != domain and len(found) >= GROUP_AT:
            summed.append(f"{len(found)} names under {parent}, such as {found[0].host}")
            found = []
        plain += found
    out = [f"{r.host}: {_how(r)}" for r in plain[:MAX_LINES]]
    if len(plain) > MAX_LINES:
        out.append(f"and {len(plain) - MAX_LINES} more")
    out += summed
    if wild:
        out.append("Wildcard certificates: " + ", ".join(f"*.{h}" for h in wild))
    return out


def text(db: Session, domain: str, names: list[str]) -> tuple[str, str]:
    """The alert's title and message (app.services.alert_texts)."""
    return render(db, KIND, domain=domain, names="\n".join(names))


def tell(
    db: Session,
    domain: str,
    new: list[DomainName],
    app: App | None,
    now: datetime | None = None,
) -> Alert | None:
    """One alert for the new names of one look, when the kind is on. A name is marked told with the
    time of the alert that told it: a fresh alert's own time, or this look's when it folds into
    today's alert, whose message then lists every name told since that alert was made."""
    if not new or app is None or KIND not in enabled_kinds(db):
        return None
    now = now or utcnow()
    earlier = _same_alert(db, KIND, text(db, domain, [])[0], app, None, SEVERITY)
    if earlier is not None:
        for row in new:
            row.reported_at = max(now, earlier.at)
        db.flush()
        since = select(DomainName).where(
            DomainName.domain == domain, DomainName.reported_at >= earlier.at
        )
        told = list(db.scalars(since))
    else:
        told = new
    title, message = text(db, domain, lines(told, domain))
    alert = create_alert(
        db,
        KIND,
        title,
        message,
        app=app,
        severity=SEVERITY,
        link=f"/apps/{app.id}/inventory?tab=domains&view=table&show=new",
    )
    if earlier is None:
        for row in new:
            row.reported_at = alert.at
        db.flush()
    return alert
