"""Tables for threat matching: inventory_items (what you run, names and versions only), threats (one
advisory or CVE), threat_matches (one version of one source a threat touches, first seen and gone),
threat_feeds (where each feed got to) and package_latest (the newest public version of a package
name). A match's source is an app or a server, so no foreign key; the hourly sync removes rows of
sources that are gone.
Uses: app.db. Used by: worker.jobs.threats, app.services (threats, inventory).
"""

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow


class InventoryItem(Base):
    __tablename__ = "inventory_items"
    __table_args__ = (
        UniqueConstraint(
            "source_type", "source_id", "ecosystem", "name", "version", name="uq_inventory_item"
        ),
        Index("ix_inventory_name", "ecosystem", "name"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # app_sbom, app_frontend, server_package or os.
    source_type: Mapped[str] = mapped_column(String(16))
    source_id: Mapped[int] = mapped_column(Integer)  # the app's or the server's id
    ecosystem: Mapped[str] = mapped_column(String(64))  # OSV's name: npm, PyPI, Debian:12
    name: Mapped[str] = mapped_column(String(255))
    version: Mapped[str] = mapped_column(String(128))
    purl: Mapped[str] = mapped_column(String(512), default="")
    exposure: Mapped[str] = mapped_column(String(16), default="shipped")  # shipped, dev, server
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # When the sync compared it with the threats already known; None: new since the last sync.
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class PackageLatest(Base):
    """The newest version a public registry lists for a package name, and the licence it names
    for that version. Latest is empty when the registry doesn't know the name: a private package,
    usually. License is empty when the registry names none. Licences is version to licence for
    the versions the apps use ("" when the registry names none for that version)."""

    __tablename__ = "package_latest"

    ecosystem: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), primary_key=True)
    latest: Mapped[str] = mapped_column(String(128), default="")
    license: Mapped[str] = mapped_column(String(255), default="")
    licences: Mapped[dict[str, str]] = mapped_column(JSON, default=dict)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Threat(Base):
    __tablename__ = "threats"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ref: Mapped[str] = mapped_column(String(128), unique=True)  # GHSA-..., MAL-..., CVE-...
    aliases: Mapped[list[str]] = mapped_column(JSON, default=list)
    cves: Mapped[list[str]] = mapped_column(JSON, default=list)
    kind: Mapped[str] = mapped_column(String(16))  # package, malicious or product
    title: Mapped[str] = mapped_column(String(512), default="")
    severity: Mapped[str] = mapped_column(String(16), default="unknown")
    exploited: Mapped[bool] = mapped_column(Boolean, default=False)
    exploited_on: Mapped[str | None] = mapped_column(String(10), nullable=True)  # KEV's dateAdded
    epss: Mapped[float | None] = mapped_column(Float, nullable=True)  # 0 to 1
    # Worth showing under Watching when nothing in the inventory matches.
    serious: Mapped[bool] = mapped_column(Boolean, default=False)
    # [{"ecosystem": "npm", "name": "lodash", "fixed": ["4.17.21"]}], for packages added later.
    packages: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # The alert went out (or the first sync stayed quiet): never a second one for this threat.
    alerted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ThreatMatch(Base):
    __tablename__ = "threat_matches"
    __table_args__ = (
        UniqueConstraint(
            "threat_id",
            "source_type",
            "source_id",
            "ecosystem",
            "name",
            "version",
            name="uq_threat_match",
        ),
        Index("ix_threat_match_source", "source_type", "source_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    threat_id: Mapped[int] = mapped_column(ForeignKey("threats.id", ondelete="CASCADE"), index=True)
    source_type: Mapped[str] = mapped_column(String(16))
    source_id: Mapped[int] = mapped_column(Integer)
    ecosystem: Mapped[str] = mapped_column(String(64))
    name: Mapped[str] = mapped_column(String(255))
    version: Mapped[str] = mapped_column(String(128))
    exposure: Mapped[str] = mapped_column(String(16), default="shipped")
    state: Mapped[str] = mapped_column(String(16))  # affects, may_affect or fixed
    fixed_version: Mapped[str] = mapped_column(String(128), default="")  # empty: no fix yet
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    fixed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ThreatFeed(Base):
    """One row per feed ("osv:npm", "kev", "epss") plus "sync" for the job itself."""

    __tablename__ = "threat_feeds"

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    status: Mapped[str] = mapped_column(String(16), default="ok")  # ok or failed
    error: Mapped[str] = mapped_column(Text, default="")
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ok_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cursor: Mapped[str] = mapped_column(String(64), default="")  # the newest change handled
    etag: Mapped[str] = mapped_column(String(255), default="")
    # More changes wait than one run takes; the next sync comes sooner.
    behind: Mapped[bool] = mapped_column(Boolean, default=False)
    # False until the feed has read its first backlog; that backlog stays quiet.
    seeded: Mapped[bool] = mapped_column(Boolean, default=False)
    data: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
