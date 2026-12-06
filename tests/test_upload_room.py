"""Tests for asking whether an upload fits before sending it: GET /api/uploads/room answers now,
later (no free slot, or too little free disk at the moment) or never (over the size cap, or more
than the disk holds) with a sentence saying why; it is for signed-in people only and changes
nothing; and both upload routes refuse a file of a known size on the same grounds before a byte
is stored.

Uses: tests.helpers, tests.upload_helpers, app.services.uploads. Used by: pytest.
"""

from collections import namedtuple
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import App, Upload, UploadSession
from app.services import uploads
from core.config import get_settings
from core.uploads import MB
from tests.helpers import client, setup_admin
from tests.upload_helpers import on_disk, zip_bytes

REPO: dict[str, bytes | str] = {"shop-main/README.md": "# Shop\n"}
GB = 1024 * MB
Usage = namedtuple("Usage", "total used free")


def _admin() -> TestClient:
    c = client()
    setup_admin(c)
    return c


def _disk(monkeypatch: pytest.MonkeyPatch, total: int, free: int) -> None:
    monkeypatch.setattr(uploads.shutil, "disk_usage", lambda _: Usage(total, total - free, free))


def _room(c: TestClient, size: int) -> Any:
    r = c.get("/api/uploads/room", params={"size": size})
    assert r.status_code == 200, r.text
    return r.json()


def _send(c: TestClient, body: bytes, **params: Any) -> Any:
    query = {"kind": "repo_zip", "filename": "shop-main.zip", **params}
    return c.post(
        "/api/uploads", params=query, content=body, headers={"Content-Type": "application/zip"}
    )


def _start(c: TestClient, size: int) -> Any:
    query = {"kind": "repo_zip", "filename": "shop-main.zip", "size": size}
    return c.post("/api/uploads/parts", params=query)


def test_a_file_that_fits_and_one_over_the_size_cap(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = _admin()
    _disk(monkeypatch, 40 * GB, 20 * GB)
    monkeypatch.setenv("UPLOAD_MAX_MB", "3")
    get_settings.cache_clear()
    assert _room(c, 3 * MB) == {"fits": "now", "waits_for": None, "reason": ""}
    over = _room(c, 3 * MB + 1)
    assert over["fits"] == "never" and over["waits_for"] is None
    assert over["reason"] == "This file is larger than 3 MB, the most one upload may be."
    assert c.get("/api/uploads/room", params={"size": 0}).status_code == 422
    assert c.get("/api/uploads/room").status_code == 422


def test_no_free_slot_means_later_until_a_scan_ends(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = _admin()
    _disk(monkeypatch, 40 * GB, 20 * GB)
    body = zip_bytes(REPO)
    for i in range(uploads.MAX_WAITING):
        assert _room(c, len(body))["fits"] == "now"
        assert _send(c, body, name=f"App {i}").status_code == 201
    full = _room(c, len(body))
    assert full == {"fits": "later", "waits_for": "slot", "reason": uploads.QUEUE_FULL}
    # Asking changed nothing: the same files, the same apps, no upload opened.
    assert db.query(Upload).count() == db.query(App).count() == uploads.MAX_WAITING
    assert db.query(UploadSession).count() == 0
    # A file that can never fit is told so even while the slots are full.
    monkeypatch.setenv("UPLOAD_MAX_MB", "1")
    get_settings.cache_clear()
    assert _room(c, MB + 1)["fits"] == "never"
    first = db.query(Upload).order_by(Upload.id).first()
    assert first is not None
    assert c.post(f"/api/scans/{first.scan_id}/cancel").status_code == 200  # its file goes
    assert _room(c, len(body))["fits"] == "now"


def test_the_disk_decides_between_later_and_never(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = _admin()
    reserve = uploads.DISK_RESERVE
    # Free space for the file and the reserve, to the byte: it fits. One byte more: later.
    _disk(monkeypatch, 40 * GB, 50 * MB + reserve)
    assert _room(c, 50 * MB)["fits"] == "now"
    short = _room(c, 50 * MB + 1)
    assert short == {"fits": "later", "waits_for": "disk", "reason": uploads.DISK_FULL}
    # A disk that is too small even when empty: never, and the sentence says how large it is.
    monkeypatch.setenv("UPLOAD_MAX_MB", "2000")
    get_settings.cache_clear()
    _disk(monkeypatch, GB, GB // 2)
    never = _room(c, GB - reserve + 1)
    assert never["fits"] == "never" and never["waits_for"] is None
    assert never["reason"] == uploads.disk_too_small(GB)
    assert never["reason"].endswith("for this server: its disk holds 1.0 GB in all.")
    assert _room(c, GB - reserve)["fits"] == "later"  # it would fit an empty disk


def test_a_disk_that_cant_be_asked_is_left_out(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = _admin()

    def broken(_: object) -> None:
        raise OSError("no such device")

    monkeypatch.setattr(uploads.shutil, "disk_usage", broken)
    assert _room(c, 50 * MB)["fits"] == "now"


def test_both_upload_routes_refuse_before_a_byte_is_stored(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = _admin()
    body = zip_bytes(REPO)
    _disk(monkeypatch, 40 * GB, uploads.DISK_RESERVE)  # the reserve is all that is free
    whole = _send(c, body)
    assert whole.status_code == 429 and whole.json()["detail"] == uploads.DISK_FULL
    parts = _start(c, 60 * MB)
    assert parts.status_code == 429 and parts.json()["detail"] == uploads.DISK_FULL
    _disk(monkeypatch, 50 * MB, 50 * MB)  # a disk smaller than the file and the reserve
    never = _start(c, 60 * MB)
    assert never.status_code == 413 and "its disk holds 50 MB in all" in never.json()["detail"]
    assert not on_disk(Path(get_settings().upload_dir))
    assert db.query(UploadSession).count() == 0 and db.query(Upload).count() == 0
    _disk(monkeypatch, 40 * GB, 20 * GB)
    assert _send(c, body).status_code == 201


def test_only_signed_in_people_may_ask(db: Session) -> None:
    assert client().get("/api/uploads/room", params={"size": 1}).status_code == 401
