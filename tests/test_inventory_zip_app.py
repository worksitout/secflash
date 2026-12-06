"""Tests for the package list of an app made from an uploaded repo zip: it has code and no linked
repo, so its inventory rows must survive the hourly threat job's clean-up, be filled from the
stored SBOM, and be served (the SBOM download and counts, MCP's get_app, what the repo uses),
also after a mobile build is uploaded to the same app.
Uses: worker.jobs.threats.inventory, app.services (sbom, app_kind, repo_scan), tests.threat_fakes,
tests.build_fixtures, tests.upload_helpers, worker.main.
Used by: pytest.
"""

import gzip
import json
import secrets

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, AppSbom, CheckResult, InventoryItem, Upload
from app.services import sbom
from app.services.app_kind import code_source
from app.services.repo_scan import app_repo_scan
from core.uploads import APK, REPO_ZIP, ZIP_CODE
from core.uploads import code_source as core_code_source
from tests.build_fixtures import debug_apk
from tests.helpers import client, setup_admin
from tests.threat_fakes import add_app
from tests.upload_helpers import zip_bytes
from worker.jobs.threats import inventory
from worker.jobs.threats.inventory import Item
from worker.main import run_one

DOC = {
    "bomFormat": "CycloneDX",
    "components": [
        {
            "type": "library",
            "name": "lodash",
            "version": "4.17.20",
            "purl": "pkg:npm/lodash@4.17.20",
        }
    ],
}


def _uploaded(db: Session, app: App, kind: str) -> None:
    """What app.services.uploads.accept leaves once the file's scan has ended: the upload's row
    (its file deleted) and the newest file's kind on the app."""
    row = Upload(app_id=app.id, kind=kind, stored_name=secrets.token_hex(16), size_bytes=1)
    row.sha256, row.state, row.deleted_at = "0" * 64, "scanned", utcnow()
    db.add(row)
    app.upload_kind = kind
    db.commit()


def _zip_app(db: Session, kind: str = REPO_ZIP) -> App:
    app = add_app(db, name="zipped")
    app.url = app.host = app.repo = None
    _uploaded(db, app, kind)
    return app


def _store(db: Session, app: App, repo: str = ZIP_CODE) -> None:
    assert sbom.store(db, app.id, repo, "", DOC, (1, 0))
    db.commit()


def _rows(db: Session, app: App) -> list[str]:
    q = select(InventoryItem.name).where(InventoryItem.source_id == app.id)
    return list(db.scalars(q))


def test_code_source_names_the_repo_or_the_upload(db: Session) -> None:
    zipped, build, bare = _zip_app(db), _zip_app(db, APK), add_app(db, name="bare")
    assert code_source(db, zipped) == ZIP_CODE
    assert code_source(db, build) == "" and code_source(db, bare) == ""
    zipped.repo = "acme/shop"  # a linked repo is the app's code, whatever was uploaded before
    assert code_source(db, zipped) == "acme/shop"
    assert core_code_source("acme/shop", True) == "acme/shop"
    assert core_code_source(None, True) == ZIP_CODE and core_code_source(None, False) == ""


def test_a_mobile_build_uploaded_later_takes_no_code_away(db: Session) -> None:
    """The app's upload_kind follows the newest file. Its code is still the repo zip's: the
    list stays served, and the hourly clean-up keeps (and can refill) its packages."""
    app = _zip_app(db)
    _store(db, app)
    inventory.save_items(db, "app_sbom", app.id, [Item("npm", "lodash", "4.17.20")])
    data = {"repo": None, "commit": None, "repo_scan": {"services": [], "covered": []}}
    db.add(CheckResult(app_id=app.id, source="code_scan", data=data))
    _uploaded(db, app, APK)
    assert app.upload_kind == APK and code_source(db, app) == ZIP_CODE
    inventory.drop_gone(db)
    db.commit()
    assert _rows(db, app) == ["lodash"]
    info = sbom.info(db, app)
    assert info is not None and info["packages"] == 1
    assert app_repo_scan(db, app)["state"] == "scanned"
    # Rows a clean-up already took (before this was fixed) come back from the stored list.
    db.execute(delete(InventoryItem).where(InventoryItem.source_id == app.id))
    db.commit()
    inventory.drop_gone(db)
    inventory.fill_from_stored(db)
    db.commit()
    assert _rows(db, app) == ["lodash"]


def test_uploading_a_build_to_a_zip_app_keeps_its_code(db: Session) -> None:
    c = client()
    setup_admin(c)
    sent = c.post(
        "/api/uploads",
        params={"kind": "repo_zip", "filename": "shop.zip", "name": "Shop"},
        content=zip_bytes({"package.json": '{"name": "shop"}', "index.js": "x = 1\n"}),
    )
    assert sent.status_code == 201, sent.text
    app_id = sent.json()["app_id"]
    while run_one(db):
        pass
    db.expire_all()
    build = c.post(
        "/api/uploads",
        params={"kind": "build", "filename": "shop.apk", "app_id": app_id},
        content=debug_apk(),
    )
    assert build.status_code == 201, build.text
    db.expire_all()
    app = db.get(App, app_id)
    assert app is not None and app.upload_kind == APK
    assert code_source(db, app) == ZIP_CODE


def test_the_threat_jobs_clean_up_keeps_a_zip_apps_packages(db: Session) -> None:
    app = _zip_app(db)
    _store(db, app)
    inventory.save_items(db, "app_sbom", app.id, [Item("npm", "lodash", "4.17.20")])
    db.commit()
    inventory.drop_gone(db)
    inventory.fill_from_stored(db)
    db.commit()
    assert _rows(db, app) == ["lodash"]


def test_the_stored_list_of_a_zip_app_fills_an_empty_inventory(db: Session) -> None:
    app = _zip_app(db)
    _store(db, app)
    inventory.drop_gone(db)
    inventory.fill_from_stored(db)
    db.commit()
    assert _rows(db, app) == ["lodash"]


def test_rows_still_go_when_the_stored_list_is_of_other_code(db: Session) -> None:
    # A zip app whose stored list is of a repo it no longer links, an app with no code at all,
    # and a mobile build (its file is not a repo): none of them keeps package rows.
    was_linked, bare, build = _zip_app(db), add_app(db, name="bare"), _zip_app(db, APK)
    _store(db, was_linked, "acme/old")
    _store(db, build)
    for app in (was_linked, bare, build):
        inventory.save_items(db, "app_sbom", app.id, [Item("npm", "lodash", "4.17.20")])
    db.commit()
    inventory.drop_gone(db)
    inventory.fill_from_stored(db)
    db.commit()
    assert db.scalar(select(InventoryItem)) is None
    assert sbom.info(db, was_linked) is None and sbom.info(db, build) is None


def test_a_zip_apps_list_is_served(db: Session) -> None:
    app = _zip_app(db)
    assert sbom.info(db, app) is None  # nothing stored yet
    _store(db, app)
    info = sbom.info(db, app)
    assert info is not None and info["packages"] == 1 and info["repo"] == ZIP_CODE
    found = sbom.read(db, app)
    assert found is not None and json.loads(found[1]) == DOC
    assert json.loads(gzip.decompress(db.get(AppSbom, app.id).data)) == DOC  # type: ignore[union-attr]


def test_what_a_zip_apps_code_uses_is_served(db: Session) -> None:
    app = _zip_app(db)
    assert app_repo_scan(db, app)["state"] == "not_scanned"
    data = {"repo": None, "commit": None, "repo_scan": {"services": [], "covered": []}}
    db.add(CheckResult(app_id=app.id, source="code_scan", data=data))
    db.commit()
    got = app_repo_scan(db, app)
    assert got["state"] == "scanned" and got["repo"] == "Repo zip"
    assert app_repo_scan(db, add_app(db, name="bare"))["state"] == "no_repo"
