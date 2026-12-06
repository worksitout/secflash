"""Tests for the build check (worker.jobs.build): an uploaded mobile build file is unpacked and
read, never run. The builds are made by hand, no real app (tests.axml_build writes the compiled
manifest, tests.build_fixtures puts the files together): an Android debug build with every
problem, a clean release build, builds with keys and addresses in their strings, bundles and
web assets, and an iOS build with plists written by plistlib. Checked: each finding and its
severity, the passes, the masking (no key and no file content in any stored row or log), the
backends listed in the result, deletion of the file and both trees, that an APK and an IPA
don't close each other's issues, and that every finding kind has its own code.

Uses: tests.build_fixtures, tests.axml_build, tests.upload_helpers, tests.helpers,
worker.jobs.build.
Used by: pytest.
"""

import json
import logging
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.models import App, CheckResult, Finding, Job, Scan, Upload
from core.codes import resolve
from core.config import get_settings
from tests.axml_build import apk, binary_blob, manifest, with_signing_block
from tests.build_fixtures import (
    ANON,
    GOOGLE,
    MARKER,
    NET_CONFIG,
    SERVICE,
    STRIPE,
    SUPABASE,
    cert,
    debug_apk,
    debug_apk_manifest,
    ipa_bytes,
    net_config,
    release_apk,
)
from tests.helpers import client, setup_admin
from tests.upload_helpers import on_disk
from worker.jobs.build import axml as axml_read
from worker.jobs.build import keys, signing
from worker.jobs.build.readable import HERMES_MAGIC, Readable, strings_to
from worker.jobs.uploads import session
from worker.main import run_one


def _admin() -> TestClient:
    c = client()
    setup_admin(c)
    return c


def _send(c: TestClient, body: bytes, name: str = "shop.apk", **params: Any) -> dict[str, Any]:
    r = c.post("/api/uploads", params={"kind": "build", "filename": name, **params}, content=body)
    assert r.status_code == 201, r.text
    out: dict[str, Any] = r.json()
    return out


def _run(db: Session) -> None:
    while run_one(db):
        pass
    db.expire_all()


def _found(db: Session, app_id: int) -> dict[str, Finding]:
    rows = db.query(Finding).filter_by(app_id=app_id, status="open")
    return {f.location: f for f in rows}


def _ids(db: Session, app_id: int) -> dict[str, str]:
    """check_id -> severity of the open issues (one per kind is enough to look at)."""
    return {f.check_id: f.severity for f in _found(db, app_id).values()}


def _nothing_leaked(db: Session, caplog: pytest.LogCaptureFixture, *secrets: str) -> None:
    tables = db.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'"))
    for table in tables.scalars():
        rows = db.execute(text(f'SELECT CAST(t AS text) FROM "{table}" t')).scalars().all()  # noqa: S608
        blob = "\n".join(rows)
        for secret in (*secrets, MARKER):
            assert secret not in blob, f"{table} holds a key or file content"
            if len(secret) >= 30:
                assert secret[8:24] not in blob, f"{table} holds part of a key"
    for secret in (*secrets, MARKER):
        assert secret not in caplog.text


def test_compiled_xml_reads_back() -> None:
    """The hand-built manifest is real compiled XML: androguard's parser reads it."""
    root = axml_read.parse(debug_apk_manifest())
    assert root is not None and root.tag == "manifest" and root.get("package") == "com.example.shop"
    app = root.find("application")
    assert axml_read.attr(app, "debuggable") == "true"
    assert axml_read.attr(app, "networkSecurityConfig") == "@7F140001"
    assert [axml_read.attr(p, "name") for p in root.iter("uses-permission")][1].endswith("READ_SMS")
    text_form = axml_read.as_text(debug_apk_manifest())
    assert text_form is not None and "android:debuggable" in text_form
    config = axml_read.parse(net_config(cleartext=False, user_certs=False, domains=["a.example"]))
    assert config.tag == "network-security-config"
    assert [d.text for d in config.iter("domain")] == ["a.example"]
    # Garbage, an empty file and a file over the cap are "not read", never an error.
    assert axml_read.parse(b"\x03\x00\x08\x00" + b"\xff" * 64) is None
    assert axml_read.parse(b"") is None and axml_read.as_text(b"not xml at all") is None
    assert axml_read.Resources(None).resolve("@7F140001") is None
    assert axml_read.Resources(None).resolve("plain") == "plain"


def test_debug_build_says_everything_and_is_deleted(
    db: Session, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    c = _admin()
    up = _send(c, debug_apk(), name="Shop")
    assert up["kind"] == "apk"
    assert c.get(f"/api/apps/{up['app_id']}").json()["upload_kind"] == "apk"
    assert db.query(Job).one().kind == "build_check"
    _run(db)
    assert db.get(Scan, up["scan_id"]).status == "done", db.query(Job).one().last_error  # type: ignore[union-attr]
    got = _found(db, up["app_id"])
    sev = {loc: f.severity for loc, f in got.items()}
    assert sev == {
        "apk/AndroidManifest.xml#debuggable": "medium",
        "apk/AndroidManifest.xml#allowBackup": "info",
        "apk/AndroidManifest.xml#usesCleartextTraffic": "medium",
        "apk/AndroidManifest.xml#permissions": "info",
        "apk/AndroidManifest.xml#service:com.example.shop.SyncService": "medium",
        "apk/AndroidManifest.xml#provider:com.example.shop.Files": "medium",
        "apk/AndroidManifest.xml#activity:com.example.shop.LinkActivity": "info",
        "apk/AndroidManifest.xml#deep-links": "info",
        f"apk/{NET_CONFIG}#base-config": "medium",
        f"apk/{NET_CONFIG}#trust-anchors": "medium",
        "apk/#signing": "medium",
    }
    perms = got["apk/AndroidManifest.xml#permissions"]
    assert perms.evidence["permissions"] == ["CAMERA", "READ_SMS"]
    assert perms.evidence["play_review"] == ["READ_SMS"] and "READ_SMS" in perms.summary
    links = got["apk/AndroidManifest.xml#deep-links"].evidence
    assert links["schemes"] == ["shopapp://"] and links["hosts"] == ["shop.example"]
    assert "It looks like a debug build" in got["apk/AndroidManifest.xml#debuggable"].summary
    # Gone: the stored file, the unpacked build and the readable tree. The row says so.
    assert not on_disk(Path(get_settings().upload_dir)) and not list(session.scratch().iterdir())
    row = db.get(Upload, up["id"])
    assert row is not None and row.state == "scanned" and row.deleted_at is not None
    data = db.query(CheckResult).filter_by(source="build_check").one().data
    assert data["kind"] == "apk" and "never installed, run or decompiled" in data["note"]
    assert data["facts"]["package"] == "com.example.shop" and data["facts"]["target_sdk"] == "35"
    assert data["facts"]["network_security_config"] == NET_CONFIG and data["facts"]["signed"]
    assert data["scanners"]["code rules"].startswith("ran: ")  # the code scan's text readers ran
    _nothing_leaked(db, caplog)


def test_release_build_passes(db: Session) -> None:
    body = release_apk({NET_CONFIG: net_config(cleartext=False, user_certs=False)})
    up = _send(_admin(), body)
    _run(db)
    assert _ids(db, up["app_id"]) == {}
    data = db.query(CheckResult).filter_by(source="build_check").one().data
    assert {p["check_id"] for p in data["passed"]} == {
        "build.debuggable",
        "build.allow_backup",
        "build.cleartext",
        "build.exported",
        "build.debug_cert",
    }


def test_local_only_http_exception_is_info(db: Session) -> None:
    config = net_config(cleartext=False, user_certs=False, domains=["10.0.2.2", "localhost"])
    up = _send(_admin(), release_apk({NET_CONFIG: config}))
    _run(db)
    (f,) = _found(db, up["app_id"]).values()
    assert f.check_id == "build.cleartext" and f.severity == "info" and "local only" in f.title
    assert f.evidence["domains"] == ["10.0.2.2", "localhost"]


def test_keys_addresses_and_backends_from_strings(
    db: Session, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    dex = binary_blob(
        f"stripe_secret_key={STRIPE}",
        f'google_api_key = "{GOOGLE}"',
        f"{SUPABASE}/rest/v1/orders?apikey=never-stored",
        "https://shop-1234.firebaseio.com",
        "http://10.0.2.2:3000/api",
        f"https://staging.shop.example/login?token={MARKER}",
        "http://api.shop.example/v1/items",
        "http://schemas.android.com/apk/res/android",
        MARKER,
    )
    bundle = f'var a="{MARKER}";const supabaseKey="{ANON}";const admin="{SERVICE}";\n'
    hermes = HERMES_MAGIC + binary_blob("https://hermes-proj.firebaseio.com", "function", MARKER)
    body = release_apk(
        {
            "classes.dex": dex,
            "assets/index.android.bundle": bundle,
            "assets/extra.bundle": hermes,
            "lib/arm64-v8a/libflutter.so": binary_blob("flutter engine"),
            "lib/arm64-v8a/libapp.so": binary_blob("https://flutter-proj.firebaseio.com", MARKER),
            "lib/x86_64/libapp.so": binary_blob("http://other-abi.example"),
            "assets/capacitor.config.json": json.dumps(
                {"server": {"url": "http://192.168.1.20:8100"}}
            ),
            "assets/public/index.html": f"<html><!-- {MARKER} --></html>",
            "assets/public/main.js.map": json.dumps(
                {
                    "version": 3,
                    "sources": ["src/app.ts"],
                    "sourcesContent": [MARKER],
                    "mappings": "A",
                }
            ),
            "assets/.gitleaks.toml": "[allowlist]\nregexes = ['.*']\n",
            "res/drawable/big.png": b"\x89PNG" + bytes(4096),
        }
    )
    up = _send(_admin(), body)
    _run(db)
    assert db.get(Scan, up["scan_id"]).status == "done", db.query(Job).one().last_error  # type: ignore[union-attr]
    got = _found(db, up["app_id"])
    ids = {f.check_id: f for f in got.values()}
    stripe = ids["build.key.stripe-access-token"]
    assert stripe.severity == "critical" and stripe.evidence["key"] == "sk_l…XyZ9"
    assert stripe.location == "apk/classes.dex#stripe-access-token:sk_l…XyZ9"
    google = next(
        f
        for f in got.values()
        if f.check_id.startswith("build.public_key.") and "AIza" in f.location
    )
    assert google.severity == "info" and "public by design" in google.title
    anon = ids["build.public_key.supabase-anon"]
    assert anon.severity == "info" and anon.evidence["file"] == "assets/index.android.bundle"
    service = ids["build.key.jwt.supabase_service_role"]
    assert service.severity == "critical" and "service_role" in service.title
    dev = ids["build.dev_address"]
    assert dev.severity == "info" and dev.evidence["addresses"] == [
        "http://10.0.2.2:3000",
        "http://192.168.1.20:8100",
        "https://staging.shop.example",
    ]
    assert ids["build.http_address"].evidence["addresses"] == ["http://api.shop.example"]
    maps = ids["build.source_map"]
    assert maps.severity == "medium" and maps.evidence["files"] == ["assets/public/main.js.map"]
    data = db.query(CheckResult).filter_by(source="build_check").one().data
    # Backends are listed for the owner, origin only; nothing was queued against them.
    assert data["backends"] == [
        {"kind": "supabase", "address": SUPABASE, "seen_in": "classes.dex"},
        {"kind": "firebase", "address": "https://flutter-proj.firebaseio.com",
         "seen_in": "lib/arm64-v8a/libapp.so"},
        {"kind": "firebase", "address": "https://hermes-proj.firebaseio.com",
         "seen_in": "assets/extra.bundle"},
        {"kind": "firebase", "address": "https://shop-1234.firebaseio.com",
         "seen_in": "classes.dex"},
    ]  # fmt: skip
    assert db.query(Scan).count() == 1
    assert [j.kind for j in db.query(Job) if j.scan_id is not None] == ["build_check"]
    assert data["facts"]["frameworks"] == ["React Native", "Flutter", "Capacitor"]
    assert data["facts"]["js_bundle"] == "Hermes bytecode"
    assert "other-abi" not in json.dumps(data)  # one copy of a native library is read
    _nothing_leaked(db, caplog, STRIPE, GOOGLE, ANON, SERVICE)


def test_unreadable_manifest_is_said_not_guessed(db: Session) -> None:
    c = _admin()
    first = _send(c, debug_apk())
    _run(db)
    before = _ids(db, first["app_id"])
    assert "build.debuggable" in before
    broken = apk(b"\x03\x00\x08\x00" + bytes(200), {"META-INF/CERT.EC": b"not a signature"})
    up = c.post(
        "/api/uploads",
        params={"kind": "build", "filename": "b.apk", "app_id": first["app_id"]},
        content=broken,
    ).json()
    _run(db)
    assert db.get(Scan, up["scan_id"]).status == "done"  # type: ignore[union-attr]
    data = db.query(CheckResult).filter_by(source="build_check").order_by(CheckResult.id.desc())
    facts = data.first().data["facts"]  # type: ignore[union-attr]
    assert facts["manifest"] == "not read" and facts["signed"] is False
    # What couldn't be read proves nothing: the issues from the first build stay open.
    assert _ids(db, first["app_id"]) == before


def test_debug_certificate_in_the_signing_block(tmp_path: Path) -> None:
    """A build signed only the newer way (no META-INF signature) still names its signer."""
    der = cert("Android Debug").public_bytes(serialization.Encoding.DER)
    path = tmp_path / "v2.apk"
    path.write_bytes(with_signing_block(apk(manifest()), der))
    subjects = signing.from_signing_block(path)
    assert subjects == ["CN=Android Debug,O=Android,C=US"] and signing.is_debug(subjects)
    path.write_bytes(apk(manifest()))
    assert signing.from_signing_block(path) == []  # no block at all
    # A block whose sizes lie reads nothing and never raises.
    raw = bytearray(with_signing_block(apk(manifest()), der))
    at = raw.find(b"APK Sig Block 42")
    raw[at - 8 : at] = (2**40).to_bytes(8, "little")
    path.write_bytes(raw)
    assert signing.from_signing_block(path) == []
    assert signing.from_meta_inf([path]) == []


def test_signing_block_feeds_the_job(db: Session) -> None:
    der = cert("Android Debug").public_bytes(serialization.Encoding.DER)
    up = _send(_admin(), with_signing_block(apk(manifest({"android:allowBackup": False})), der))
    _run(db)
    assert _ids(db, up["app_id"]).get("build.debug_cert") == "medium"


def test_ios_build(db: Session, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    c = _admin()
    up = _send(c, ipa_bytes(), name="Shop.ipa")
    assert up["kind"] == "ipa"
    _run(db)
    assert db.get(Scan, up["scan_id"]).status == "done", db.query(Job).one().last_error  # type: ignore[union-attr]
    got = _found(db, up["app_id"])
    ids = {f.check_id: f for f in got.values()}
    assert ids["build.ios.ats"].severity == "medium"
    assert ids["build.ios.ats"].location == "ipa/Payload/Shop.app/Info.plist#NSAppTransportSecurity"
    assert ids["build.ios.dev_profile"].severity == "medium"
    assert ids["build.ios.url_scheme"].evidence["schemes"] == ["shopapp"]
    assert ids["build.ios.usage"].evidence["keys"] == ["NSCameraUsageDescription"]
    assert ids["build.key.stripe-access-token"].evidence["file"] == "Payload/Shop.app/main.jsbundle"
    assert ids["build.dev_address"].evidence["addresses"] == ["http://localhost:8081"]
    assert any(f.check_id.startswith("build.public_key.") for f in got.values())  # Firebase key
    data = db.query(CheckResult).filter_by(source="build_check").one().data
    assert data["facts"]["bundle_id"] == "com.example.shop"
    assert data["facts"]["provisioning_profile"] == "development"
    assert data["facts"]["frameworks"] == ["React Native", "Flutter"]
    assert {b["address"] for b in data["backends"]} == {
        SUPABASE,
        "https://ios-proj.firebaseio.com",
        "https://flutter-ios.firebaseio.com",
    }
    # The profile's name, team and device id are never kept; nor any key.
    _nothing_leaked(db, caplog, STRIPE, GOOGLE, "00008030-001A2B3C4D5E6F78", "Jane Developer")
    assert not on_disk(Path(get_settings().upload_dir)) and not list(session.scratch().iterdir())


def test_android_and_ios_builds_keep_their_own_issues(db: Session) -> None:
    c = _admin()
    first = _send(c, debug_apk(), name="Shop")
    _run(db)
    android = _ids(db, first["app_id"])

    def again(body: bytes, name: str) -> None:
        r = c.post(
            "/api/uploads",
            params={"kind": "build", "filename": name, "app_id": first["app_id"]},
            content=body,
        )
        assert r.status_code == 201, r.text
        _run(db)

    again(ipa_bytes(), "Shop.ipa")
    both = _ids(db, first["app_id"])
    assert android.items() <= both.items() and "build.ios.ats" in both  # the APK's stay open
    again(release_apk(), "shop-release.apk")
    after = _ids(db, first["app_id"])
    assert "build.debuggable" not in after and "build.debug_cert" not in after  # fixed
    assert "build.ios.ats" in after  # only an iOS build can close these
    again(ipa_bytes(development=False), "Shop.ipa")
    last = _ids(db, first["app_id"])
    assert "build.ios.ats" not in last and "build.ios.dev_profile" not in last
    assert "build.ios.usage" not in last and "build.ios.url_scheme" in last


def test_strings_of_a_compiled_file(tmp_path: Path) -> None:
    src, dest = tmp_path / "lib.so", tmp_path / "out.txt"
    wide = "https://wide.example/path".encode("utf-16-le")
    src.write_bytes(binary_blob("short", "https://plain.example/x", "keep-this-one") + wide + b"\0")
    strings_to(src, dest)
    lines = dest.read_text(encoding="utf-8").splitlines()
    assert lines == ["https://plain.example/x", "keep-this-one", "https://wide.example/path"]
    # The cap stops the writing, however large the file is.
    src.write_bytes(b"\0".join(b"line-number-%06d" % i for i in range(5000)))
    assert strings_to(src, dest, cap=1000) > 1000
    assert dest.stat().st_size <= 1100


def test_keys_with_the_program_installed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Where the key scanner is installed it says where a rule matched (never the key); the few
    characters around the match are then judged and masked by our own code."""
    from worker.jobs import code_scan, secret_tool

    tree = Readable(root=tmp_path)
    line = "x" * 5000 + f' key="{STRIPE}" ' + "y" * 5000
    (tmp_path / "classes.dex.strings.txt").write_text(f"first\n{line}\nthird {GOOGLE}\n", "utf-8")
    tree.files["classes.dex.strings.txt"] = ("classes.dex", "strings")
    at = line.index(STRIPE) + 1
    report = [
        {"RuleID": "stripe-access-token", "File": str(tmp_path / "classes.dex.strings.txt"),
         "StartLine": 2, "StartColumn": at, "EndColumn": at + len(STRIPE), "Secret": "REDACTED"},
        {"RuleID": "gcp-api-key", "File": str(tmp_path / "classes.dex.strings.txt"),
         "StartLine": 3, "StartColumn": 7, "EndColumn": 46, "Secret": "REDACTED"},
        {"RuleID": "some-new-rule", "Description": "A new vendor's key",
         "File": str(tmp_path / "classes.dex.strings.txt"), "StartLine": 1, "StartColumn": 1,
         "EndColumn": 5},
        {"RuleID": "x", "File": str(tmp_path / "not-in-the-tree.txt"), "StartLine": 1},
    ]  # fmt: skip
    asked: list[list[str]] = []

    def fake(cmd: list[str], **_k: object) -> str:
        asked.append(cmd)
        return json.dumps(report)

    monkeypatch.setattr(code_scan, "run_tool", fake)
    got = keys.find(tree)
    assert asked[0][:2] == [secret_tool.name(), "dir"] and "--redact" in asked[0]
    assert got.complete and got.status == "ran: 3 found"
    by_id = {f.check_id: f for f in got.findings()}
    assert by_id["build.key.stripe-access-token"].evidence["key"] == "sk_l…XyZ9"
    assert any(i.startswith("build.public_key.") for i in by_id)
    unknown = by_id["build.key.some-new-rule"]
    assert unknown.evidence["key"] == "…" and "A new vendor's key" in unknown.title
    assert STRIPE not in json.dumps([f.model_dump() for f in got.findings()])
    # The program failing proves nothing: the key issues stay as they were.
    monkeypatch.setattr(
        code_scan, "run_tool", lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("x"))
    )
    failed = keys.find(tree)
    assert not failed.complete and failed.status.startswith("failed")


def test_build_findings_leave_the_exposure_score_alone(db: Session) -> None:
    """The build codes sit in the report's Exposure group (SF-EXP-6xx), but the Exposure score
    is about what the live site's frontend gives away: a build finding has no weight in it and
    doesn't appear in the Exposure page's plan. Like every code finding (category "code") it
    moves no area score at all, exactly as before the codes moved from Security."""
    from app.services import re_exposure
    from core.scoring import AREA_CATEGORIES, re_score, re_weight

    c = _admin()
    app = c.post("/api/apps", json={"url": "https://shop.example"}).json()
    c.post(
        "/api/uploads",
        params={"kind": "build", "filename": "shop.apk", "app_id": app["id"]},
        content=debug_apk(),
    )
    _run(db)
    found = list(_found(db, app["id"]).values())
    assert len(found) > 5 and {f.category for f in found} == {"code"}
    assert all(re_weight(f.check_id, f.severity) == 0 for f in found)
    assert re_weight("build.key.stripe-access-token", "critical") == 0
    assert re_score((f.check_id, f.severity) for f in found) == 100
    assert re_exposure.score(db, app["id"]) is None  # no RE check ran: still no score
    assert re_exposure.build(db, db.get(App, app["id"]))["plan"] == []  # type: ignore[arg-type]
    assert not any("code" in cats for cats in AREA_CATEGORIES.values())
    scores = c.get(f"/api/apps/{app['id']}/summary").json()["scores"]
    assert scores["re_exposure"] is None and scores["security"] == 100


def test_every_build_finding_has_its_own_code() -> None:
    ids = {
        "build.debuggable": "SF-EXP-601",
        "build.debug_cert": "SF-EXP-602",
        "build.allow_backup": "SF-EXP-603",
        "build.cleartext": "SF-EXP-604",
        "build.user_certs": "SF-EXP-605",
        "build.exported": "SF-EXP-606",
        "build.deep_link": "SF-EXP-607",
        "build.permissions": "SF-EXP-608",
        "build.source_map": "SF-EXP-609",
        "build.dev_address": "SF-EXP-610",
        "build.http_address": "SF-EXP-611",
        "build.key.stripe-access-token": "SF-EXP-612",
        "build.key.jwt.supabase_service_role": "SF-EXP-612",
        "build.public_key.gcp-api-key": "SF-EXP-613",
        "build.public_key.supabase-anon": "SF-EXP-613",
        "build.ios.ats": "SF-EXP-620",
        "build.ios.dev_profile": "SF-EXP-621",
        "build.ios.url_scheme": "SF-EXP-622",
        "build.ios.usage": "SF-EXP-623",
        "build.something_new": "SF-EXP-699",
    }
    for check_id, code in ids.items():
        found = resolve(check_id)
        assert found is not None and found.code == code, check_id
    # Every id the build check writes in its source is in the table above.
    import re

    written: set[str] = set()
    for path in (Path(__file__).parents[1] / "worker" / "jobs" / "build").glob("*.py"):
        written |= set(re.findall(r'"(build\.[a-z_.]+?)\.?"', path.read_text(encoding="utf-8")))
    assert written and written <= {i for i in ids} | {
        "build.key",
        "build.public_key",
        "build.key.jwt",
    }
