"""Tests for the one list of text readers (worker.jobs.code_text): agent config, code rules and
the mobile checks run through it in that order; the mobile reader sees what was found before it
(a key gitleaks already reported on a line is not repeated, nor a service_role issue the web
rule filed); the mobile frameworks it found come back for Inventory; keep_open answers for all
three; and an uploaded repo zip of a mobile app gets the mobile checks and the framework list.

Uses: worker.jobs (code_text, code_mobile), tests.code_mobile_helpers, tests.helpers,
tests.upload_helpers. Used by: pytest.
"""

from pathlib import Path

from sqlalchemy.orm import Session

from app.models import CheckResult, Finding, Scan
from core.findings import Category, FindingIn, Severity
from tests.code_mobile_helpers import FIXTURES, REPO, SHA
from tests.helpers import client, setup_admin
from tests.upload_helpers import zip_bytes
from worker.jobs import code_mobile, code_text
from worker.main import run_one

LEAKY = FIXTURES / "expo_leaky"
NAMES = ["agent config", "code rules", "mobile app", "copied libraries"]


def test_the_readers_run_in_order_and_hand_on_the_mobile_list() -> None:
    assert [name for name, _ in code_text.READERS] == NAMES
    got = code_text.read(LEAKY, REPO, SHA, [], [])
    assert list(got.scanners) == NAMES
    assert got.scanners["mobile app"].startswith("ran: Expo (.)")
    assert got.mobile == [{"framework": "Expo", "path": "."}]
    ids = {f.check_id for f in got.findings}
    assert any(i.startswith(code_mobile.MOBILE_PREFIX) for i in ids)
    assert any(i.startswith(code_mobile.STORE_PREFIX) for i in ids)
    # One finding per (check, place): the mobile reader doesn't repeat what code rules filed.
    places = [(f.check_id, f.location) for f in got.findings]
    assert len(places) == len(set(places))


def test_the_mobile_reader_sees_what_was_found_before_it() -> None:
    alone = code_mobile.scan(LEAKY, REPO, SHA, [], [])
    secret = next(f for f in alone.findings if f.check_id.endswith("shipped_secret"))
    line = secret.evidence["line"]
    leak = FindingIn(
        check_id="code.secret.generic-api-key",
        category=Category.code,
        severity=Severity.medium,
        title="x",
        location=f"{REPO}/{secret.evidence['file']}#abc:{line}",
        evidence={"file": secret.evidence["file"], "line": line},
    )
    without = code_text.read(LEAKY, REPO, SHA, [], [])
    told = code_text.read(LEAKY, REPO, SHA, [], [], [leak])
    key = (secret.check_id, secret.location)
    assert key in {(f.check_id, f.location) for f in without.findings}
    after = {(f.check_id, f.location): f for f in told.findings}
    # The line gitleaks reported is gone from the mobile finding (or the finding with it).
    assert key not in after or line not in (after[key].evidence.get("lines") or [])
    assert len(told.findings) <= len(without.findings)


def test_keep_open_answers_for_every_reader() -> None:
    got = code_text.read(LEAKY, REPO, SHA, [], [])
    assert len(got.parts) == len(NAMES)
    mobile = got.parts[2]
    mobile.unread = {"src/big.ts"}
    held = {"file": "src/big.ts"}
    assert got.keep_open(code_mobile.MOBILE_PREFIX + "cleartext", held)
    assert not got.keep_open(code_mobile.MOBILE_PREFIX + "cleartext", {"file": "src/api.ts"})
    assert not got.keep_open("code.dependency", held)  # not a reader's kind


def _files(root: Path) -> dict[str, bytes | str]:
    return {
        f"app-main/{p.relative_to(root).as_posix()}": p.read_bytes()
        for p in root.rglob("*")
        if p.is_file()
    }


def test_an_uploaded_zip_of_a_mobile_app_gets_the_mobile_checks(db: Session) -> None:
    c = client()
    setup_admin(c)
    r = c.post(
        "/api/uploads",
        params={"kind": "repo_zip", "filename": "app.zip", "name": "Mobile"},
        content=zip_bytes(_files(LEAKY)),
    )
    assert r.status_code == 201, r.text
    while run_one(db):
        pass
    db.expire_all()
    assert db.get(Scan, r.json()["scan_id"]).status == "done"  # type: ignore[union-attr]
    data = db.query(CheckResult).filter_by(source="code_scan").one().data
    assert data["mobile"] == [{"framework": "Expo", "path": "."}]
    assert data["scanners"]["mobile app"].startswith("ran: Expo (.)")
    found = db.query(Finding).filter_by(app_id=r.json()["app_id"]).all()
    assert any(f.check_id.startswith(code_mobile.MOBILE_PREFIX) for f in found)
    assert any(f.category == "store" for f in found)
    assert all(f.location.startswith("upload") for f in found if f.category == "store")
