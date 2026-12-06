"""Tests for uploading a file in parts: three parts give the same upload as one request; a part
at the wrong offset, a total over the cap, bytes beyond the promised size, another person's
upload id and a lapsed upload are refused; the temporary file and its row go on every refusal
that ends the upload, on Stop and in the sweep; nothing a client sends names a path.

Uses: tests.helpers, tests.upload_helpers, app.services.upload_parts, worker.main.
Used by: pytest.
"""

import os
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, Job, Upload, UploadSession
from app.services import upload_parts
from core.config import get_settings
from core.uploads import MB
from tests.helpers import client, invite_user, setup_admin
from tests.upload_helpers import on_disk, zip_bytes
from worker.main import sweep_uploads

REPO: dict[str, bytes | str] = {
    "shop-main/README.md": "# Shop\n",
    "shop-main/app.js": "console.log('hi')\n",
    "shop-main/blob.bin": os.urandom(6000),
}


def _admin() -> TestClient:
    c = client()
    setup_admin(c)
    return c


def _stored() -> set[str]:
    return on_disk(Path(get_settings().upload_dir))


def _start(c: TestClient, size: int, kind: str = "repo_zip", **params: Any) -> Any:
    query = {"kind": kind, "filename": "shop-main.zip", "size": size, **params}
    return c.post("/api/uploads/parts", params=query)


def _part(c: TestClient, upload_id: str, offset: int, body: bytes) -> Any:
    return c.put(
        f"/api/uploads/parts/{upload_id}",
        params={"offset": offset},
        content=body,
        headers={"Content-Type": "application/octet-stream"},
    )


def _open(c: TestClient, body: bytes, **params: Any) -> str:
    r = _start(c, len(body), **params)
    assert r.status_code == 201, r.text
    assert r.json()["part_bytes"] == upload_parts.PART_BYTES < 100 * MB
    return str(r.json()["upload_id"])


def _nothing_left(db: Session) -> None:
    db.expire_all()
    assert not _stored() and db.query(UploadSession).count() == 0
    assert db.query(Upload).count() == 0 and db.query(App).count() == 0


def test_three_parts_are_accepted_like_one_request(db: Session) -> None:
    c = _admin()
    body = zip_bytes(REPO)
    third = len(body) // 3
    upload_id = _open(c, body, name="Shop")
    assert _stored() == {upload_id + ".part"}
    first = _part(c, upload_id, 0, body[:third])
    assert first.status_code == 200 and first.json() == {"received": third, "upload": None}
    second = _part(c, upload_id, third, body[third : 2 * third])
    assert second.status_code == 200 and second.json()["received"] == 2 * third
    assert db.query(Upload).count() == 0 and db.query(Job).count() == 0  # nothing until the end
    last = _part(c, upload_id, 2 * third, body[2 * third :])
    assert last.status_code == 201, last.text
    in_parts = last.json()["upload"]
    assert last.json()["received"] == len(body)

    whole = c.post(
        "/api/uploads",
        params={"kind": "repo_zip", "filename": "shop-main.zip", "name": "Shop 2"},
        content=body,
    )
    assert whole.status_code == 201, whole.text
    same = ("kind", "filename", "size_bytes", "sha256", "state", "deleted_at")
    assert {k: in_parts[k] for k in same} == {k: whole.json()[k] for k in same}

    # The same row, file, app and queued scan as a single request makes.
    row = db.get(Upload, in_parts["id"])
    assert row is not None and row.user_id == 1
    folder = Path(get_settings().upload_dir)
    assert (folder / row.stored_name).read_bytes() == body
    assert _stored() == {row.stored_name, db.get(Upload, whole.json()["id"]).stored_name}  # type: ignore[union-attr]
    assert db.query(UploadSession).count() == 0
    app = c.get(f"/api/apps/{in_parts['app_id']}").json()
    assert app["name"] == "Shop" and app["upload_kind"] == "repo_zip" and app["url"] is None
    scan = c.get(f"/api/scans/{in_parts['scan_id']}").json()
    assert scan["trigger"] == "upload" and [j["kind"] for j in scan["jobs"]] == ["code_scan"]
    # The id is spent.
    assert _part(c, upload_id, 0, body).status_code == 404


def test_a_wrong_offset_is_refused_and_the_upload_goes_on(db: Session) -> None:
    c = _admin()
    body = zip_bytes(REPO)
    half = len(body) // 2
    upload_id = _open(c, body)
    assert _part(c, upload_id, 0, body[:half]).status_code == 200
    for wrong in (0, half - 1, half + 1, len(body)):
        r = _part(c, upload_id, wrong, body[half:])
        assert r.status_code == 409 and f"starts at byte {half}" in r.json()["detail"], r.text
    assert c.put(f"/api/uploads/parts/{upload_id}", content=b"x").status_code == 422  # no offset
    assert _part(c, upload_id, -1, b"x").status_code == 422
    folder = Path(get_settings().upload_dir)
    assert (folder / f"{upload_id}.part").stat().st_size == half  # nothing was written
    done = _part(c, upload_id, half, body[half:])
    assert done.status_code == 201 and done.json()["upload"]["size_bytes"] == len(body)


def test_the_total_may_not_pass_the_cap(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    c = _admin()
    monkeypatch.setenv("UPLOAD_MAX_MB", "1")
    get_settings.cache_clear()
    r = _start(c, MB + 1)
    assert r.status_code == 413 and "larger than 1 MB" in r.json()["detail"]
    assert _start(c, 0).status_code == 422
    _nothing_left(db)

    # More bytes than were promised: refused, and the upload is gone.
    body = zip_bytes(REPO)
    upload_id = _open(c, body[:-10])
    r = _part(c, upload_id, 0, body)
    assert r.status_code == 413 and "More arrived" in r.json()["detail"]
    _nothing_left(db)
    assert _part(c, upload_id, 0, body[:-10]).status_code == 404

    # The same in a later part.
    upload_id = _open(c, body[:-10])
    assert _part(c, upload_id, 0, body[:100]).status_code == 200
    assert _part(c, upload_id, 100, body[100:]).status_code == 413
    _nothing_left(db)

    # A cap lowered while the upload is open stops it at its next part.
    monkeypatch.setenv("UPLOAD_MAX_MB", "2")
    get_settings.cache_clear()
    big = zip_bytes({"blob.bin": os.urandom(MB + 4096)})
    upload_id = _open(c, big)
    assert _part(c, upload_id, 0, big[:1000]).status_code == 200
    monkeypatch.setenv("UPLOAD_MAX_MB", "1")
    get_settings.cache_clear()
    assert _part(c, upload_id, 1000, big[1000:]).status_code == 413
    _nothing_left(db)


def test_one_part_may_not_pass_the_part_limit(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    c = _admin()
    monkeypatch.setattr(upload_parts, "PART_MAX", 1000)
    body = zip_bytes(REPO)
    upload_id = _open(c, body)
    r = _part(c, upload_id, 0, body[:1001])
    assert r.status_code == 413 and "part is too large" in r.json()["detail"]
    _nothing_left(db)


def test_another_persons_upload_id_is_not_found(db: Session) -> None:
    admin = _admin()
    member, _ = invite_user(admin)
    body = zip_bytes(REPO)
    half = len(body) // 2
    upload_id = _open(member, body)
    assert _part(member, upload_id, 0, body[:half]).status_code == 200
    r = _part(admin, upload_id, half, body[half:])  # even an admin: it is the member's
    assert r.status_code == 404 and "No such upload" in r.json()["detail"]
    assert admin.delete(f"/api/uploads/parts/{upload_id}").status_code == 204  # and can't stop it
    assert _part(client(), upload_id, half, body[half:]).status_code == 401
    assert _start(client(), 10).status_code == 401
    assert _stored() == {upload_id + ".part"}
    done = _part(member, upload_id, half, body[half:])
    assert done.status_code == 201, done.text
    assert db.get(Upload, done.json()["upload"]["id"]).user_id == 2  # type: ignore[union-attr]


def test_a_lapsed_upload_is_refused_and_swept(db: Session) -> None:
    c = _admin()
    body = zip_bytes(REPO)
    half = len(body) // 2
    upload_id = _open(c, body)
    assert _part(c, upload_id, 0, body[:half]).status_code == 200
    row = db.get(UploadSession, upload_id)
    assert row is not None
    # Each part gives it another hour.
    assert timedelta(minutes=59) < row.expires_at - utcnow() <= upload_parts.IDLE
    row.expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    r = _part(c, upload_id, half, body[half:])
    assert r.status_code == 410 and "waited too long" in r.json()["detail"]
    _nothing_left(db)

    # The worker's sweep removes one nobody came back to, and leaves a live one alone.
    lapsed, live = _open(c, body), _open(c, body)
    row = db.get(UploadSession, lapsed)
    assert row is not None
    row.expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    assert sweep_uploads(db) == 1
    db.expire_all()
    assert _stored() == {live + ".part"}
    assert [s.id for s in db.query(UploadSession)] == [live]

    # A temporary file that vanished (the folder was cleared) ends the upload too.
    (Path(get_settings().upload_dir) / f"{live}.part").unlink()
    assert _part(c, live, 0, body).status_code == 410
    _nothing_left(db)


@pytest.mark.parametrize(
    ("body", "kind", "says"),
    [
        (b"\x89PNG\r\n\x1a\n" + b"\0" * 300, "repo_zip", "not a zip"),
        (b"PK\x03\x04" + b"\0" * 300, "repo_zip", "damaged"),
        (zip_bytes({"AndroidManifest.xml": "x", "classes.dex": "x"}), "repo_zip", "not a repo zip"),
        (zip_bytes(REPO), "build", "not a mobile build"),
    ],
)
def test_a_refused_file_leaves_nothing_behind(
    db: Session, body: bytes, kind: str, says: str
) -> None:
    """The same refusals as the single-request upload, with the same words."""
    c = _admin()
    upload_id = _open(c, body, kind=kind)
    half = len(body) // 2
    r = _part(c, upload_id, 0, body[:half])
    if r.status_code == 200:
        r = _part(c, upload_id, half, body[half:])
    assert r.status_code == 400 and says in r.json()["detail"], r.text
    whole = c.post("/api/uploads", params={"kind": kind, "filename": "a.zip"}, content=body)
    assert whole.status_code == 400 and whole.json()["detail"] == r.json()["detail"]
    _nothing_left(db)


def test_an_empty_part_ends_the_upload(db: Session) -> None:
    c = _admin()
    upload_id = _open(c, zip_bytes(REPO))
    assert _part(c, upload_id, 0, b"").status_code == 400
    _nothing_left(db)


def test_stop_and_the_two_open_uploads_per_person(db: Session) -> None:
    c = _admin()
    body = zip_bytes(REPO)
    first, second = _open(c, body), _open(c, body)
    assert _stored() == {first + ".part", second + ".part"}
    third = _open(c, body)  # the oldest gives way
    assert _stored() == {second + ".part", third + ".part"}
    assert _part(c, first, 0, body).status_code == 404
    assert c.delete(f"/api/uploads/parts/{second}").status_code == 204
    assert c.delete(f"/api/uploads/parts/{second}").status_code == 204  # twice is fine
    assert _stored() == {third + ".part"}
    assert _part(c, third, 0, body).status_code == 201


def test_nothing_a_client_sends_names_a_path(db: Session) -> None:
    c = _admin()
    body = zip_bytes(REPO)
    for bad in ("..%2F..%2Fetc%2Fpasswd", "../x", "a" * 32 + ".part", "A" * 32, "abc"):
        r = c.put(f"/api/uploads/parts/{bad}", params={"offset": 0}, content=body)
        assert r.status_code in (404, 405, 422), (bad, r.status_code)
        assert c.delete(f"/api/uploads/parts/{bad}").status_code in (404, 405, 422)
    with pytest.raises(ValueError):
        upload_parts.path_of("../../etc/passwd")
    # The file's own name is only shown back, cut to plain characters.
    upload_id = _open(c, body, filename="../../evil/../shop.zip")
    folder = Path(get_settings().upload_dir)
    assert {p.name for p in folder.parent.rglob("*") if p.is_file()} == {upload_id + ".part"}
    done = _part(c, upload_id, 0, body)
    assert done.status_code == 201 and done.json()["upload"]["filename"] == "shop.zip"
    row = db.get(Upload, done.json()["upload"]["id"])
    assert row is not None
    assert {p.name for p in folder.parent.rglob("*") if p.is_file()} == {row.stored_name}


def test_the_checks_that_need_no_bytes_run_at_the_start(db: Session) -> None:
    c = _admin()
    body = zip_bytes(REPO)
    assert _start(c, len(body), app_id=999).status_code == 404
    done = _part(c, _open(c, body), 0, body).json()["upload"]
    # A file for this app is still waiting for its scan: no second one, in parts or whole.
    r = _start(c, len(body), app_id=done["app_id"])
    assert r.status_code == 409 and "still waiting" in r.json()["detail"]
    assert db.query(UploadSession).count() == 0
