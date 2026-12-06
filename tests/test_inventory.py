"""Tests for the inventory: SBOM purls to OSV ecosystems, frontend libraries, the local server's
packages and OS, saving by difference, closing a match when its version goes away, previews left
out, filling from stored data, gone sources.
Uses: worker.jobs.threats.inventory, app.models, tests.threat_fakes. Used by: pytest.
"""

import gzip
import json
from datetime import timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, AppSbom, CheckResult, InventoryItem, Server, ThreatMatch
from tests.threat_fakes import add_app, add_threat
from worker.jobs.server import audit
from worker.jobs.threats import inventory
from worker.jobs.threats.inventory import Item

SBOM = {
    "bomFormat": "CycloneDX",
    "components": [
        {"type": "library", "name": "next", "version": "15.0.0", "purl": "pkg:npm/next@15.0.0"},
        {
            "type": "library",
            "group": "@acme",
            "name": "ui",
            "version": "1.2.3",
            "purl": "pkg:npm/%40acme/ui@1.2.3",
        },
        {"type": "library", "name": "Flask", "purl": "pkg:pypi/flask@3.0.0"},
        {"type": "library", "name": "gin", "purl": "pkg:golang/github.com/gin-gonic/gin@v1.9.1"},
        {"type": "library", "name": "core", "purl": "pkg:maven/org.acme/core@2.0?type=jar"},
        {"type": "library", "name": "rails", "purl": "pkg:gem/rails@7.0.0"},
        {"type": "library", "name": "serde", "purl": "pkg:cargo/serde@1.0.0"},
        {"type": "library", "name": "guzzle", "purl": "pkg:composer/guzzlehttp/guzzle@7.0"},
        {"type": "library", "name": "unknown", "purl": "pkg:swift/acme/unknown@1"},
        {"type": "library", "name": "no-purl", "version": "1"},
        {"type": "application", "name": "package-lock.json"},
        {
            "type": "library",
            "name": "jest",
            "scope": "excluded",
            "purl": "pkg:npm/jest@29.0.0",
        },
        {
            "type": "library",
            "name": "vitest",
            "purl": "pkg:npm/vitest@2.0.0",
            "properties": [{"name": "aquasecurity:trivy:Dev", "value": "true"}],
        },
    ],
}


def test_sbom_components_become_items_in_osv_ecosystems() -> None:
    by = {(i.ecosystem, i.name): i for i in inventory.items_from_sbom(SBOM)}
    assert set(by) == {
        ("npm", "next"),
        ("npm", "@acme/ui"),
        ("PyPI", "flask"),
        ("Go", "github.com/gin-gonic/gin"),
        ("Maven", "org.acme:core"),
        ("RubyGems", "rails"),
        ("crates.io", "serde"),
        ("Packagist", "guzzlehttp/guzzle"),
        ("npm", "jest"),
        ("npm", "vitest"),
    }
    assert by[("npm", "@acme/ui")].version == "1.2.3"
    assert by[("npm", "@acme/ui")].purl == "pkg:npm/%40acme/ui@1.2.3"
    assert by[("Go", "github.com/gin-gonic/gin")].version == "v1.9.1"
    assert by[("npm", "next")].exposure == "shipped"
    assert by[("npm", "jest")].exposure == "dev"
    assert by[("npm", "vitest")].exposure == "dev"


def test_an_unreadable_sbom_gives_nothing() -> None:
    assert inventory.items_from_sbom({}) == []
    assert inventory.items_from_sbom({"components": ["x", {"purl": 5}]}) == []


def test_frontend_libraries_use_their_npm_names_once_each() -> None:
    items = inventory.items_from_libraries(
        [
            {"url": "https://a.example/m.js", "library": "moment.js", "version": "2.29.0"},
            {"url": "https://a.example/n.js", "library": "moment.js", "version": "2.29.0"},
            {"url": "https://a.example/j.js", "library": "jquery", "version": "1.12.4"},
            {"url": "https://a.example/x.js", "library": "", "version": "1"},
        ]
    )
    assert [(i.ecosystem, i.name, i.version, i.exposure) for i in items] == [
        ("npm", "jquery", "1.12.4", "shipped"),
        ("npm", "moment", "2.29.0", "shipped"),
    ]


def test_names_compare_the_way_each_ecosystem_treats_them() -> None:
    assert inventory.norm_name("PyPI", "Zope.Interface_x") == "zope-interface-x"
    assert inventory.norm_name("npm", "React") == "react"
    assert inventory.norm_name("Debian:12", "OpenSSL") == "openssl"


def test_dev_keys_list_only_packages_that_never_ship() -> None:
    doc = {
        "components": [
            {"purl": "pkg:npm/jest@29.0.0", "scope": "excluded"},
            {"purl": "pkg:pypi/Py.Test@8.0.0", "properties": [{"name": "dev", "value": "true"}]},
            {"purl": "pkg:npm/lodash@4.17.15", "scope": "excluded"},
            {"purl": "pkg:npm/lodash@4.17.15"},  # also shipped: not dev only
        ]
    }
    assert inventory.dev_keys(doc) == {("npm", "jest", "29.0.0"), ("PyPI", "py-test", "8.0.0")}


def test_exposure_keys_read_the_sbom_and_the_live_site(db: Session) -> None:
    app = add_app(db)
    inventory.save_items(
        db,
        "app_sbom",
        app.id,
        [Item("npm", "jest", "29.0.0", exposure="dev"), Item("npm", "next", "15.0.0")],
    )
    inventory.save_items(db, "app_frontend", app.id, [Item("npm", "jQuery", "3.4.1")])
    db.commit()
    dev, live = inventory.exposure_keys(db, app.id)
    assert dev == {("npm", "jest", "29.0.0")}
    assert live == {("npm", "jquery", "3.4.1")}
    assert inventory.exposure_keys(db, app.id + 1) == (set(), set())


def test_saving_again_keeps_the_rows_and_only_adds_whats_new(db: Session) -> None:
    app = add_app(db)
    first = [Item("npm", "next", "15.0.0"), Item("npm", "lodash", "4.17.20")]
    inventory.save_items(db, "app_sbom", app.id, first)
    db.commit()
    for row in db.scalars(select(InventoryItem)):
        row.checked_at = utcnow()
    db.commit()
    inventory.save_items(db, "app_sbom", app.id, [first[0], Item("npm", "lodash", "4.17.21")])
    db.commit()
    rows = {r.version: r for r in db.scalars(select(InventoryItem))}
    assert set(rows) == {"15.0.0", "4.17.21"}
    assert rows["15.0.0"].checked_at is not None  # already looked at
    assert rows["4.17.21"].checked_at is None  # the next sync looks at it


def test_a_match_closes_when_the_inventory_no_longer_has_that_version(db: Session) -> None:
    app = add_app(db)
    other = add_app(db, "other")
    items = [Item("npm", "lodash", "4.17.20")]
    inventory.save_items(db, "app_sbom", app.id, items)
    inventory.save_items(db, "app_sbom", other.id, items)
    threat = add_threat(db)
    seen = utcnow() - timedelta(days=3)
    for source_id in (app.id, other.id):
        db.add(
            ThreatMatch(
                threat_id=threat.id,
                source_type="app_sbom",
                source_id=source_id,
                ecosystem="npm",
                name="lodash",
                version="4.17.20",
                exposure="shipped",
                state="affects",
                first_seen_at=seen,
            )
        )
    db.commit()
    inventory.save_items(db, "app_sbom", app.id, [Item("npm", "lodash", "4.17.21")])
    db.commit()
    rows = {m.source_id: m for m in db.scalars(select(ThreatMatch))}
    assert rows[app.id].state == "fixed" and rows[app.id].fixed_at is not None
    assert rows[other.id].state == "affects" and rows[other.id].fixed_at is None


def test_a_preview_stays_out_of_the_inventory(db: Session) -> None:
    parent = add_app(db)
    preview = add_app(db, "pr-1", parent_id=parent.id)
    inventory.update_app_frontend(
        db, preview, [{"url": "https://x/j.js", "library": "jquery", "version": "1.0.0"}]
    )
    inventory.update_app_sbom(db, preview, SBOM)
    db.commit()
    assert db.scalar(select(InventoryItem)) is None


def test_the_first_sync_fills_the_inventory_from_whats_stored(db: Session) -> None:
    app = add_app(db, repo="acme/shop")
    db.add(
        AppSbom(
            app_id=app.id,
            repo="acme/shop",
            commit="abc",
            packages=1,
            licenses=0,
            data=gzip.compress(json.dumps(SBOM).encode()),
        )
    )
    db.add(
        CheckResult(
            app_id=app.id,
            source="js_checks",
            data={"libraries": [{"url": "u", "library": "jquery", "version": "1.12.4"}]},
        )
    )
    db.commit()
    inventory.fill_from_stored(db)
    db.commit()
    kinds = {(r.source_type, r.name) for r in db.scalars(select(InventoryItem))}
    assert ("app_sbom", "next") in kinds and ("app_frontend", "jquery") in kinds


def test_gone_sources_lose_their_rows_without_counting_as_fixed(db: Session) -> None:
    app = add_app(db)
    gone = app.id
    inventory.save_items(db, "app_sbom", gone, [Item("npm", "lodash", "4.17.20")])
    threat = add_threat(db)
    db.add(
        ThreatMatch(
            threat_id=threat.id,
            source_type="app_sbom",
            source_id=gone,
            ecosystem="npm",
            name="lodash",
            version="4.17.20",
            exposure="shipped",
            state="affects",
            first_seen_at=utcnow(),
        )
    )
    db.commit()
    db.delete(db.get(App, gone))
    db.commit()
    inventory.drop_gone(db)
    db.commit()
    assert db.scalar(select(InventoryItem)) is None
    assert db.scalar(select(ThreatMatch)) is None


def test_the_local_server_saves_names_versions_and_its_os(db: Session) -> None:
    server = Server(name="box", host="box.example", is_local=True)
    db.add(server)
    db.commit()
    raw = {
        "supported": True,
        "files": {
            "etc/os-release": 'ID=ubuntu\nVERSION_ID="24.04"\nVERSION="24.04.1 LTS (Noble)"\n',
            "var/lib/dpkg/status": (
                "Package: libssl3t64\nStatus: install ok installed\nSource: openssl\n"
                "Version: 3.0.13-0ubuntu3.4\n\n"
            ),
        },
    }
    inventory.update_server(db, server, raw)
    db.commit()
    rows = {
        (r.source_type, r.ecosystem, r.name, r.version) for r in db.scalars(select(InventoryItem))
    }
    assert rows == {
        ("server_package", "Ubuntu:24.04:LTS", "openssl", "3.0.13-0ubuntu3.4"),
        ("os", "os", "ubuntu", "24.04"),
    }
    # A box that can't be read keeps what it had.
    inventory.update_server(db, server, {"supported": False, "files": {}})
    db.commit()
    assert db.scalar(select(InventoryItem)) is not None


def test_the_audit_saves_the_list_and_a_failure_never_fails_the_audit(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = Server(name="box", host="box.example", is_local=True)
    db.add(server)
    db.commit()
    status = "Package: curl\nStatus: install ok installed\nVersion: 7.88\n\n"
    raw = {
        "supported": True,
        "files": {"etc/os-release": "ID=debian\nVERSION_ID=12\n", "var/lib/dpkg/status": status},
    }
    audit.save_inventory(db, server, None)  # host-audit didn't answer: nothing changes
    audit.save_inventory(db, server, raw)
    db.commit()
    assert db.scalar(select(InventoryItem.name).where(InventoryItem.ecosystem == "Debian:12")) == (
        "curl"
    )

    def broken(*_: object) -> None:
        raise RuntimeError("no")

    monkeypatch.setattr(inventory, "update_server", broken)
    audit.save_inventory(db, server, raw)
    db.commit()
