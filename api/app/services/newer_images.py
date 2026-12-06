"""Newer container images, as Diun reports them: the optional diun compose profile watches the
images in infra/diun/images.yml and posts each "a newer one is out" to the api
(app.routes.server_watch). This keeps one row per image for the Server page and sends one alert
per image per new version (kind image_update). Nothing is ever updated: bumping a pin stays the
owner's call.

Counts as newer: a tag Diun calls new that is higher than the tag images.yml pins, or a new build
of the pinned tag itself (Diun's "update"). Other tags' rebuilds are dropped. A row goes away once
the pin reaches its tag; a new build's row after NEW_BUILD_KEPT (the pin's digest can't be read
here). Stored on the local server's server_protections row "newer_images".
Uses: app.models (Server, ServerProtection), app.services (alert_topics, alerts,
alert_texts), core.config.
Used by: app.routes.server_watch, app.services.server_watch.
"""

import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Alert, Server, ServerProtection
from app.services import alert_topics
from app.services.alert_texts import render
from app.services.alerts import create_alert
from core.config import get_settings

ROW = "newer_images"
ALERT_KIND = "image_update"
NEW_BUILD_KEPT = timedelta(days=30)
MAX_IMAGES = 60
MAX_NOTIFIED = 30
NAME_LINE = re.compile(r"^-\s*name:\s*['\"]?([^\s'\"#]+)", re.M)
IMAGE = re.compile(r"^[\w.\-/:@]{1,300}$")


def split(image: str) -> tuple[str, str]:
    """ "docker.io/library/postgres:16.15-alpine" as its repository and tag."""
    image = image.partition("@")[0]
    head, sep, tail = image.rpartition(":")
    if not sep or "/" in tail:  # no tag: only a registry port has a colon
        return image, "latest"
    return head, tail


def version(tag: str) -> list[int]:
    return [int(n) for n in re.findall(r"\d+", tag)]


def pinned() -> dict[str, str]:
    """The tag images.yml pins for each repository; empty when the file isn't there."""
    try:
        text = Path(get_settings().diun_images_path).read_text(errors="replace")[:200_000]
    except OSError:
        return {}
    return dict(split(name) for name in NAME_LINE.findall(text))


def short(repo: str) -> str:
    return repo.removeprefix("docker.io/").removeprefix("library/")


def _row(db: Session, server: Server) -> ServerProtection:
    found = db.scalar(
        select(ServerProtection)
        .where(ServerProtection.server_id == server.id, ServerProtection.protection_id == ROW)
        .with_for_update()
    )
    if found is None:
        found = ServerProtection(server_id=server.id, protection_id=ROW, evidence={})
        db.add(found)
        db.flush()
    return found


def record(db: Session, payload: dict[str, Any]) -> Alert | None:
    """Take one Diun notice. Returns the alert it made, or None when it was nothing new (or its
    alert is switched off; the row is kept either way)."""
    status, image = payload.get("status"), payload.get("image")
    if status not in ("new", "update") or not isinstance(image, str) or not IMAGE.match(image):
        return None
    server = db.scalar(select(Server).where(Server.is_local.is_(True)).limit(1))
    if server is None:
        return None
    repo, tag = split(image)
    running = pinned().get(repo, "")
    if status == "update" and running and tag != running:
        return None  # a rebuild of a tag this install doesn't run
    if status == "new" and running and version(tag) <= version(running):
        return None  # an older line, or the pin itself seen for the first time
    digest = str(payload.get("digest") or "")[:80]
    key = tag if status == "new" else f"{tag}@{digest}"
    found = _row(db, server)
    images = dict((found.evidence or {}).get("images") or {})
    entry = dict(images.get(repo) or {"notified": []})
    if key in entry["notified"]:
        return None
    now = utcnow()
    entry["notified"] = [*entry["notified"], key][-MAX_NOTIFIED:]
    # The row shows the highest new tag; a new build of the pin only while there is none.
    shown, rebuilt = str(entry.get("newer") or ""), bool(entry.get("new_build"))
    if status == "update":
        replaces = not shown or rebuilt
    else:
        replaces = not shown or rebuilt or version(tag) >= version(shown)
    if replaces:
        entry.update(newer=tag, new_build=status == "update", first_seen=now.isoformat())
    images[repo] = entry
    if len(images) > MAX_IMAGES:  # a list this long isn't Diun's: keep the newest
        oldest = sorted(images, key=lambda r: str(images[r].get("first_seen") or ""))
        for name in oldest[: len(images) - MAX_IMAGES]:
            del images[name]
    found.evidence = {"images": images}
    found.verified_at = now
    db.flush()
    if ALERT_KIND not in alert_topics.topics_on(db):
        return None
    uses = f"SecFlash runs {running}." if running and status == "new" else ""
    title, message = render(
        db,
        ALERT_KIND,
        "rebuild" if status == "update" else "new",
        image=short(repo),
        tag=tag,
        in_use=uses,
    )
    return create_alert(db, ALERT_KIND, title, message, severity="info")


def listed(db: Session, server: Server) -> list[dict[str, Any]]:
    """The images with something newer out, for the Server page: image, the tag in use, the
    newer tag, when it was first seen."""
    found = db.scalar(
        select(ServerProtection).where(
            ServerProtection.server_id == server.id, ServerProtection.protection_id == ROW
        )
    )
    images = (found.evidence or {}).get("images") if found else None
    if not isinstance(images, dict):
        return []
    pins, now = pinned(), utcnow()
    out = []
    for repo, entry in sorted(images.items()):
        newer, running = str(entry.get("newer") or ""), pins.get(repo, "")
        try:
            first = datetime.fromisoformat(str(entry.get("first_seen")))
        except ValueError:
            continue
        if not newer:
            continue
        if entry.get("new_build"):
            if now - first > NEW_BUILD_KEPT or (running and running != newer):
                continue
        elif running and version(newer) <= version(running):
            continue  # the pin caught up
        out.append(
            {
                "image": short(repo),
                "running": running,
                "newer": newer,
                "new_build": bool(entry.get("new_build")),
                "first_seen": first,
            }
        )
    return out
