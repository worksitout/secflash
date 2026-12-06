"""The inventory of what you run, names and versions only: an app's SBOM and frontend libraries, the
local server's packages and OS. Saved by difference; a match closes when its version goes away. A
source that couldn't be read keeps what it had. Previews stay out; rows of gone sources leave
without counting as fixed. Also answers which packages are dev only or seen on the live site,
for ranking the code scan's dependency findings. Uses: app.models, app.services, worker.jobs
(security.retire, server.packages). Used by: worker.jobs (code_scan, js_checks, server.audit,
threats).
"""

import gzip
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import unquote

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, AppSbom, InventoryItem, Server, ThreatMatch, Upload
from app.services.app_kind import code_source
from app.services.check_results import latest_result
from app.services.threats import FIXED
from core import uploads
from worker.jobs.security import retire
from worker.jobs.server import packages

APP_SBOM = "app_sbom"
APP_FRONTEND = "app_frontend"
SERVER_PACKAGE = "server_package"
OS = "os"
SERVER_SOURCES = (SERVER_PACKAGE, OS)

SHIPPED = "shipped"
DEV = "dev"
SERVER = "server"

# purl type to OSV's ecosystem name. What isn't here (deb and apk inside an image, swift...) has
# no list of changes we read, so it stays out.
PURL_TYPES = {
    "npm": "npm",
    "pypi": "PyPI",
    "golang": "Go",
    "maven": "Maven",
    "gem": "RubyGems",
    "cargo": "crates.io",
    "composer": "Packagist",
    "nuget": "NuGet",
    "pub": "Pub",
    "hex": "Hex",
}
_PURL = re.compile(r"^pkg:(?P<type>[a-z0-9.+-]+)/(?P<path>[^?#@]+)(@(?P<version>[^?#]+))?")
_DEV_PROPERTY = re.compile(r"(^|:)dev$", re.IGNORECASE)
MAX_NAME = 255
MAX_VERSION = 128
MAX_PURL = 512


@dataclass(frozen=True)
class Item:
    ecosystem: str
    name: str
    version: str
    purl: str = ""
    exposure: str = SHIPPED


def norm_name(ecosystem: str, name: str) -> str:
    """The form names compare in: lower case, and PyPI's own rule for - _ and . as one."""
    low = name.strip().lower()
    return re.sub(r"[-_.]+", "-", low) if ecosystem == "PyPI" else low


def from_purl(purl: str) -> tuple[str, str, str] | None:
    """(ecosystem, name, version), or None for a purl type we don't follow."""
    m = _PURL.match(purl)
    if m is None or m["type"] not in PURL_TYPES:
        return None
    parts = [unquote(p) for p in m["path"].split("/") if p]
    name = ":".join(parts) if m["type"] == "maven" else "/".join(parts)
    return PURL_TYPES[m["type"]], name, unquote(m["version"] or "")


def _is_dev(component: dict[str, Any]) -> bool:
    if component.get("scope") == "excluded":
        return True
    props = component.get("properties")
    return any(
        isinstance(p, dict)
        and _DEV_PROPERTY.search(str(p.get("name", "")))
        and str(p.get("value")).lower() == "true"
        for p in (props if isinstance(props, list) else [])
    )


def items_from_sbom(doc: dict[str, Any]) -> list[Item]:
    out: dict[tuple[str, str, str], Item] = {}
    found = doc.get("components") if isinstance(doc, dict) else None
    for c in found if isinstance(found, list) else []:
        purl = c.get("purl") if isinstance(c, dict) else None
        parsed = from_purl(purl) if isinstance(purl, str) else None
        if parsed is None or not isinstance(purl, str):
            continue
        ecosystem, name, version = parsed
        item = Item(ecosystem, name, version, purl[:MAX_PURL], DEV if _is_dev(c) else SHIPPED)
        key = (ecosystem, name, version)
        # A package both shipped and dev counts as shipped.
        if key not in out or out[key].exposure == DEV:
            out[key] = item
    return sorted(out.values(), key=lambda i: (i.ecosystem, i.name, i.version))


def items_from_libraries(libraries: Iterable[dict[str, Any]]) -> list[Item]:
    found = {
        (retire.npm_name(str(lib.get("library") or "")), str(lib.get("version") or ""))
        for lib in libraries
        if lib.get("library")
    }
    return [Item("npm", name, version) for name, version in sorted(found)]


def server_items(raw: dict[str, Any]) -> tuple[list[Item], list[Item]]:
    """(the packages, the OS) from host-audit's package list. Empty when it can't be read."""
    if not raw.get("supported"):
        return [], []
    files = dict(raw.get("files") or {})
    ecosystem = packages.osv_ecosystem(str(files.get("etc/os-release") or ""))
    if ecosystem is None:
        return [], []
    listed = packages.dpkg_packages(str(files.get("var/lib/dpkg/status") or ""))
    items = [Item(ecosystem, n, v, exposure=SERVER) for n, v in listed]
    distro, _, version = ecosystem.partition(":")
    release = version.split(":")[0]
    return items, [Item(OS, distro.lower(), release, exposure=SERVER)] if listed else []


def _fits(item: Item) -> bool:
    return bool(item.name) and len(item.name) <= MAX_NAME and len(item.version) <= MAX_VERSION


def _key(row: InventoryItem | ThreatMatch | Item) -> tuple[str, str, str]:
    return (row.ecosystem, row.name, row.version)


def save_items(
    db: Session,
    source_type: str,
    source_id: int,
    items: Iterable[Item],
    *,
    now: datetime | None = None,
) -> None:
    """Make the source's rows these items, and close the matches whose version went away."""
    now = now or utcnow()
    wanted = {_key(i): i for i in items if _fits(i)}
    where = (InventoryItem.source_type == source_type, InventoryItem.source_id == source_id)
    rows = list(db.scalars(select(InventoryItem).where(*where)))
    have = {_key(r): r for r in rows}
    for key, row in have.items():
        if key not in wanted:
            db.delete(row)
        else:
            row.exposure, row.purl = wanted[key].exposure, wanted[key].purl
    for key, item in wanted.items():
        if key not in have:
            db.add(
                InventoryItem(
                    source_type=source_type,
                    source_id=source_id,
                    ecosystem=item.ecosystem,
                    name=item.name,
                    version=item.version,
                    purl=item.purl,
                    exposure=item.exposure,
                    created_at=now,
                )
            )
    db.flush()
    for match in db.scalars(
        select(ThreatMatch).where(
            ThreatMatch.source_type == source_type,
            ThreatMatch.source_id == source_id,
            ThreatMatch.state != FIXED,
        )
    ):
        if _key(match) not in wanted:
            match.state, match.fixed_at = FIXED, now


Key = tuple[str, str, str]  # (ecosystem, normalised name, version)


def _norm_key(ecosystem: str, name: str, version: str) -> Key:
    return (ecosystem, norm_name(ecosystem, name), version)


def dev_keys(doc: dict[str, Any]) -> set[Key]:
    """Packages an SBOM lists only as development dependencies (one also shipped isn't here)."""
    return {
        _norm_key(i.ecosystem, i.name, i.version) for i in items_from_sbom(doc) if i.exposure == DEV
    }


def exposure_keys(db: Session, app_id: int) -> tuple[set[Key], set[Key]]:
    """(dev-only packages of the app's stored SBOM, libraries retire.js saw on its live site)."""
    rows = db.execute(
        select(
            InventoryItem.source_type,
            InventoryItem.ecosystem,
            InventoryItem.name,
            InventoryItem.version,
            InventoryItem.exposure,
        ).where(
            InventoryItem.source_id == app_id,
            InventoryItem.source_type.in_((APP_SBOM, APP_FRONTEND)),
        )
    )
    dev: set[Key] = set()
    live: set[Key] = set()
    for source, ecosystem, name, version, exposure in rows:
        if source == APP_FRONTEND:
            live.add(_norm_key(ecosystem, name, version))
        elif exposure == DEV:
            dev.add(_norm_key(ecosystem, name, version))
    return dev, live


def update_app_sbom(db: Session, app: App, doc: dict[str, Any]) -> None:
    if app.parent_id is None:
        save_items(db, APP_SBOM, app.id, items_from_sbom(doc))


def update_app_frontend(db: Session, app: App, libraries: list[dict[str, Any]]) -> None:
    if app.parent_id is None:
        save_items(db, APP_FRONTEND, app.id, items_from_libraries(libraries))


def update_server(db: Session, server: Server, raw: dict[str, Any]) -> None:
    items, os_items = server_items(raw)
    if items:
        save_items(db, SERVER_PACKAGE, server.id, items)
        save_items(db, OS, server.id, os_items)


def _known(db: Session, source_type: str) -> set[int]:
    query = select(InventoryItem.source_id).where(InventoryItem.source_type == source_type)
    return set(db.scalars(query.distinct()))


def fill_from_stored(db: Session) -> None:
    """Apps scanned before the inventory existed get it from their stored SBOM and libraries, so
    a new install of this feature doesn't wait for the next scan."""
    with_sbom, with_libs = _known(db, APP_SBOM), _known(db, APP_FRONTEND)
    for app in db.scalars(select(App).where(App.parent_id.is_(None))):
        row = db.get(AppSbom, app.id)
        if app.id not in with_sbom and row is not None and row.repo == code_source(db, app):
            update_app_sbom(db, app, json.loads(gzip.decompress(row.data)))
        result = latest_result(db, app.id, "js_checks")
        if app.id not in with_libs and result is not None:
            update_app_frontend(db, app, list((result.data or {}).get("libraries") or []))
    db.flush()


def drop_gone(db: Session) -> None:
    """Rows of deleted apps and servers, and apps whose repo link was removed or changed: their
    packages may still be out there, so nothing here says "fixed". An app made from an uploaded
    repo zip has code and no repo: its rows stay while its stored list is of that upload."""
    # Not apps.upload_kind: that is the newest file's kind, and a mobile build changes it.
    zips = select(Upload.app_id).where(Upload.kind == uploads.REPO_ZIP).distinct()
    zipped = set(db.scalars(zips))
    apps = {
        row[0]: (uploads.code_source(row[1], row[0] in zipped), row[2])
        for row in db.execute(select(App.id, App.repo, App.parent_id))
    }
    servers = set(db.scalars(select(Server.id)))
    sboms = {row[0]: row[1] for row in db.execute(select(AppSbom.app_id, AppSbom.repo))}

    def gone(source_type: str, source_id: int) -> bool:
        if source_type in SERVER_SOURCES:
            return source_id not in servers
        if source_id not in apps:
            return True
        code, parent = apps[source_id]
        unlinked = source_type == APP_SBOM and (not code or sboms.get(source_id) != code)
        return parent is not None or unlinked

    pairs: set[tuple[str, int]] = set()
    for model in (InventoryItem, ThreatMatch):
        found = db.execute(select(model.source_type, model.source_id).distinct())
        pairs |= {(row[0], row[1]) for row in found}
    for source_type, source_id in pairs:
        if gone(source_type, source_id):
            for model in (InventoryItem, ThreatMatch):
                db.execute(
                    delete(model).where(
                        model.source_type == source_type, model.source_id == source_id
                    )
                )
    db.flush()
