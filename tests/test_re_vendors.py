"""Tests for the backend-service probes in re_probe (worker.jobs.re_exposure.vendors): finding a
Supabase project, its anon and service_role keys and object-store buckets in the frontend; the
look-only Supabase REST and storage probes; the S3/Firebase object-store lister; the SSRF guard
pinning each client to the one host the page named; severities; and that only names and counts are
kept (rule 18), never row contents. Runs offline against the fake test site.

Uses: worker.jobs.re_exposure.vendors, core.targets, tests.site.server. Used by: pytest.
"""

import json

import pytest
from sqlalchemy.orm import Session

from core.findings import Severity
from core.targets import TargetBlocked, guarded_client
from tests.helpers import client, setup_admin
from tests.site.server import (
    SUPABASE_ANON,
    SUPABASE_SERVICE_ROLE,
    FakeSite,
)
from worker.jobs.re_exposure import vendors
from worker.main import run_one


def test_find_targets_supabase_and_keys() -> None:
    text = (
        "const SUPABASE_URL='https://abcdefghijklmnop.supabase.co';"
        f"const KEY='{SUPABASE_ANON}';const SR='{SUPABASE_SERVICE_ROLE}';"
    )
    t = vendors.find_targets(text)
    assert len(t.supabases) == 1
    sb = t.supabases[0]
    assert sb.host == "abcdefghijklmnop.supabase.co"
    assert sb.anon == SUPABASE_ANON and sb.service_role is True


def test_find_targets_self_hosted_url_variable() -> None:
    text = f"window.SUPABASE_URL = 'http://127.0.0.1:9000'; k='{SUPABASE_ANON}'"
    t = vendors.find_targets(text)
    assert t.supabases and t.supabases[0].base == "http://127.0.0.1:9000"


def test_find_targets_needs_an_anon_key() -> None:
    # A Supabase URL in docs, with no anon key, is not a target to probe.
    assert vendors.find_targets("see https://demo.supabase.co for examples").supabases == []


def test_find_targets_object_buckets() -> None:
    text = (
        "a='https://my-bucket.s3.amazonaws.com/x.png';"
        "b='https://s3.eu-west-1.amazonaws.com/other-bucket/y';"
        "c='https://storage.googleapis.com/gcs-bucket/z';"
        "d=\"storageBucket: 'proj-1.appspot.com'\";"
    )
    kinds = {(b.kind, b.bucket) for b in vendors.find_targets(text).buckets}
    assert ("s3", "my-bucket") in kinds
    assert ("s3", "other-bucket") in kinds
    assert ("gcs", "gcs-bucket") in kinds
    assert ("firebase", "proj-1.appspot.com") in kinds


def test_sensitive_name_and_count_parsing() -> None:
    assert vendors.sensitive_name("user_profiles") and vendors.sensitive_name("StripeCustomers")
    assert not vendors.sensitive_name("site_settings")
    assert vendors._count_from_range("0-0/1234") == 1234
    assert vendors._count_from_range("*/9") == 9
    assert vendors._count_from_range("") is None


def test_supabase_finding_severity() -> None:
    sb = vendors.Supabase("https://x.supabase.co", "x.supabase.co", SUPABASE_ANON, False)
    tables = [
        {"name": "profiles", "readable": True, "rows": 42},
        {"name": "site_settings", "readable": True, "rows": 3},
        {"name": "secrets", "readable": False, "rows": None},
    ]
    f = vendors.supabase_finding(sb, tables)
    assert f is not None and f.severity is Severity.critical
    assert f.evidence["readable_count"] == 2
    # A readable but non-sensitive table only, or an empty one, is medium not critical.
    g = vendors.supabase_finding(sb, [{"name": "site_settings", "readable": True, "rows": 3}])
    assert g is not None and g.severity is Severity.medium
    # Nothing readable: no finding (RLS is doing its job).
    assert vendors.supabase_finding(sb, [{"name": "a", "readable": False, "rows": None}]) is None


def test_buckets_finding_severity() -> None:
    listable = [{"name": "u", "store": "s3", "listable": True, "objects": 3, "public": None}]
    assert vendors.buckets_finding("https://x/", listable).severity is Severity.critical
    public = [{"name": "a", "store": "supabase", "public": True, "listable": False}]
    assert vendors.buckets_finding("https://x/", public).severity is Severity.medium
    private = [{"name": "p", "store": "supabase", "public": False, "listable": False}]
    assert vendors.buckets_finding("https://x/", private) is None


def test_guarded_client_only_hosts_blocks_other_hosts(allow_local: None) -> None:
    with guarded_client(only_hosts={"127.0.0.1"}) as c, pytest.raises(TargetBlocked):
        c.get("http://other.example/")


def test_object_store_lister_offline(allow_local: None, bad_app: FakeSite) -> None:
    host = "127.0.0.1"
    s3 = vendors.ObjectBucket("s3", host, "fake-bucket", f"{bad_app.url}/s3-listing")
    fb = vendors.ObjectBucket("firebase", host, "proj.appspot.com", f"{bad_app.url}/v0/b/proj/o")
    with guarded_client(only_hosts={host}) as c:
        s3_out = vendors.list_object_store(c, s3)
        fb_out = vendors.list_object_store(c, fb)
    assert s3_out["listable"] is True and s3_out["objects"] == 3
    assert fb_out["listable"] is True and fb_out["objects"] == 2


def _scan(db: Session, url: str, kinds: list[str]) -> list[dict[str, object]]:
    c = client()
    setup_admin(c)
    app = c.post("/api/apps", json={"url": url}).json()
    r = c.post("/api/scans", json={"app_id": app["id"], "kinds": kinds})
    assert r.status_code == 201, r.json()
    while run_one(db):
        pass
    return c.get("/api/issues", params={"app_id": app["id"]}).json()["items"]


def test_full_run_finds_readable_tables_and_public_buckets(
    db: Session, allow_local: None, bad_app: FakeSite
) -> None:
    items = _scan(db, bad_app.url, ["page_visit", "re_probe"])
    by_id = {i["check_id"]: i for i in items if i["category"] == "re"}
    assert "re.supabase_readable" in by_id and "re.public_buckets" in by_id

    sup = by_id["re.supabase_readable"]
    assert sup["severity"] == "critical"
    assert sup["evidence"]["readable_count"] == 3  # profiles, orders, public_posts; secrets 401
    names = {t["name"] for t in sup["evidence"]["tables"]}
    assert "profiles" in names and "secrets" not in names
    assert sup["evidence"]["service_role_in_frontend"] is True
    assert sup["fix"] and "fix_prompt" in str(sup)

    buckets = by_id["re.public_buckets"]
    bnames = {b["name"] for b in buckets["evidence"]["buckets"]}
    assert "avatars" in bnames and "user-uploads" not in bnames  # only the public one


def test_good_site_names_no_backend_service(db: Session, allow_local: None) -> None:
    with FakeSite("good") as good:
        items = _scan(db, good.url, ["page_visit", "re_probe"])
    ids = {i["check_id"] for i in items if i["category"] == "re"}
    assert "re.supabase_readable" not in ids and "re.public_buckets" not in ids


def test_no_row_contents_are_stored(db: Session, allow_local: None, bad_app: FakeSite) -> None:
    items = _scan(db, bad_app.url, ["page_visit", "re_probe"])
    sup = next(i for i in items if i["check_id"] == "re.supabase_readable")
    blob = json.dumps(sup)
    # Only names and counts: no anon key, no service_role key, no row payloads.
    assert SUPABASE_ANON not in blob and SUPABASE_SERVICE_ROLE not in blob
    for t in sup["evidence"]["tables"]:
        assert set(t) == {"name", "rows"}
