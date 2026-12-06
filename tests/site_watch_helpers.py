"""Helpers for the site content watch tests: pages for the fake test site (a shop's page with a
menu, products and a footer, and the shapes a hijacked page takes), a watcher that looks at the
fake site and compares without a database, and one look through the real job with what it left
behind.

Uses: app.models, worker.jobs.site_watch, worker.queue, the fake test site.
Used by: tests/test_site_watch_signals.py, tests/test_site_watch.py.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, App, Finding
from core.findings import FindingIn
from tests.site.server import FakeSite
from worker.jobs.site_watch.compare import Known, Site, compare
from worker.jobs.site_watch.findings import SOURCE
from worker.jobs.site_watch.read import look_at
from worker.jobs.site_watch.run import KIND, run_site_watch
from worker.queue import enqueue

ALERT_KIND = "site_hijack"
EVIL = "evil-collect.example"
PRODUCTS = [
    "Blue enamel mug, holds 300 ml, dishwasher safe, made in Portugal",
    "Linen tea towel in natural grey with a woven hanging loop",
    "Oak chopping board, oiled, 40 by 25 centimetres with a juice groove",
    "Cast iron trivet shaped like a leaf, heavy enough to stay put",
    "Beeswax candles, a pair, burn for about eight hours each",
    "Stoneware bowl for soup or ramen, glazed white inside",
    "Copper measuring spoons on a ring, quarter teaspoon to tablespoon",
    "Wool picnic blanket with a leather carrying strap, moss green",
]
LOGIN_FORM = (
    '<form action="/login" method="post"><input name="email"><input type="password"></form>'
)


def shop_page(
    title: str = "Fake shop",
    products: list[str] | None = None,
    *,
    head: str = "",
    body: str = "",
) -> bytes:
    """The shop's page: a menu, a list of products and a footer, the way a small site looks."""
    rows = "".join(
        f'<li class="product"><h3>{p.split(",")[0]}</h3><p>{p}</p><a href="/buy">Add</a></li>'
        for p in (PRODUCTS if products is None else products)
    )
    return (
        f"<!doctype html><html><head><title>{title}</title>"
        f'<script src="/static/app.js"></script>{head}</head><body>'
        '<header class="top"><nav><a href="/">Home</a> <a href="/shop">Shop</a> '
        '<a href="/about">About us</a> <a href="/contact">Contact</a></nav></header>'
        f'<main><h1>{title}</h1><ul class="products">{rows}</ul>{body}</main>'
        '<footer class="foot"><p>Fake shop Ltd, 1 Market Road, Smalltown. Free delivery over '
        "40 euros. Returns within 30 days. Terms, privacy and cookies.</p></footer>"
        "</body></html>"
    ).encode()


def replaced_page(title: str = "Welcome", body: str = "") -> bytes:
    """Another page altogether: another title, other words, another layout."""
    return (
        f"<html><head><title>{title}</title></head><body><center><table><tr><td>"
        f"<h1>{title}</h1><font>Verify your account now to keep access. Enter your details "
        "below and confirm within 24 hours or the account will be suspended for good.</font>"
        f"{body}</td></tr></table></center></body></html>"
    ).encode()


def watched_app(site: FakeSite, name: str = "Fake shop") -> App:
    """An app row that isn't saved: enough for a look."""
    return App(
        name=name,
        url=site.url,
        host="127.0.0.1",
        status="active",
        allowed_ports=[],
        scope_include="",
        scope_exclude="",
    )


class Watcher:
    """Looks at the fake site as the job does and compares, keeping the baselines in memory."""

    def __init__(self, site: FakeSite, name: str = "Fake shop") -> None:
        self.app = watched_app(site, name)
        self.baselines: dict[str, dict[str, Any]] = {}
        self.scan_hosts: set[str] = set()

    def look(self) -> list[FindingIn]:
        look = look_at(self.app)
        known = Known(hosts=set(self.scan_hosts))
        for baseline in self.baselines.values():
            known.forms.update(baseline.get("forms") or [])
            known.hosts.update(baseline.get("hosts") or [])
        found: list[FindingIn] = []
        for facts in look.read:
            signals, self.baselines[facts.page] = compare(
                self.baselines.get(facts.page, {}), facts, Site(self.app.name, "127.0.0.1"), known
            )
            found.extend(signals)
        return found

    def ids(self) -> list[str]:
        return sorted(f.check_id for f in self.look())


def look(db: Session, app: App, now: datetime | None = None) -> list[Finding]:
    """One look at the app through the job. Returns its open issues of the watch, oldest first."""
    run_site_watch(db, enqueue(db, KIND, {"app_id": app.id}), now=now)
    db.expire_all()
    return list(
        db.scalars(
            select(Finding)
            .where(Finding.app_id == app.id, Finding.source == SOURCE, Finding.status == "open")
            .order_by(Finding.id)
        )
    )


def alerts(db: Session) -> list[Alert]:
    return list(db.scalars(select(Alert).where(Alert.kind == ALERT_KIND).order_by(Alert.id)))
