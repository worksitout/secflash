"""Tests for confidence on stored findings: a scan's save sets it and a later save updates it,
recompute and the 0068 backfill fill old rows (also rows with odd evidence), the Issues list is
ordered most severe first and most confident within a severity and filters by level, Home's top
fixes, the report (rows, counts per level, Fix first) and the MCP issue list follow the same order
and carry the level, reason and hint.

Uses: the API client, app.services (findings, confidence), the 0068 migration, tests.mcp_helpers.
Used by: pytest.
"""

import importlib.util
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, CheckResult, Finding, Job, Scan
from app.services.confidence import recompute
from app.services.findings import record_results
from app.services.scans import maybe_close_scan
from core.confidence import LEVELS
from core.findings import Category, FindingIn, Severity
from tests.helpers import client, setup_admin
from tests.mcp_helpers import _call

LOCK = {"package": "p", "version": "1", "lockfile": "pnpm-lock.yaml"}


def _f(check: str, sev: Severity, cat: Category = Category.security, **ev: Any) -> FindingIn:
    return FindingIn(
        check_id=check,
        category=cat,
        severity=sev,
        title=check,
        location=f"https://shop.example/#{check}",
        evidence=ev,
    )


# One per level at two severities, saved in an order that is not the expected one.
CODE = [
    _f("code.dependency", Severity.medium, Category.code, **LOCK, code_use="none"),  # weak
    _f("code.pattern.sql", Severity.critical, Category.code, file="src/a.ts"),  # plausible
    _f("code.secret.aws-access-token", Severity.medium, Category.code, file="src/b.ts"),  # strong
    # weak
    _f("code.secret.generic-api-key", Severity.critical, Category.code, file="tests/a.json"),
]
HEADERS = [
    _f("headers.csp_missing", Severity.medium),  # proven
    _f("headers.no_https", Severity.critical),  # proven
]
PANELS = [_f("admin_panel.grafana", Severity.critical, panel="Grafana")]  # strong
ZAP = [_f("zap.10038", Severity.medium, confidence="2")]  # plausible
# job kind, the source its findings are filed under, the findings
RAN = [
    ("code_scan", "code_scan", CODE),
    ("headers", "headers", HEADERS),
    ("admin_panels", "admin_panels", PANELS),
    ("zap_baseline", "zap", ZAP),
]
ORDER = [
    ("headers.no_https", "proven"),
    ("admin_panel.grafana", "strong"),
    ("code.pattern.sql", "plausible"),
    ("code.secret.generic-api-key", "weak"),
    ("headers.csp_missing", "proven"),
    ("code.secret.aws-access-token", "strong"),
    ("zap.10038", "plausible"),
    ("code.dependency", "weak"),
]


def _setup(db: Session) -> tuple[TestClient, App, Scan]:
    c = client()
    setup_admin(c)
    app = db.get(App, c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"])
    assert app is not None
    now = utcnow()
    scan = Scan(app_id=app.id, kind="custom", trigger="manual", status="running", started_at=now)
    scan.summary = {}
    db.add(scan)
    db.flush()
    for kind, source, items in RAN:
        db.add(Job(kind=kind, scan_id=scan.id, status="done", attempts=1, finished_at=now))
        db.add(CheckResult(app_id=app.id, scan_id=scan.id, source=source, data={}))
        record_results(db, app, source, items, scan=scan)
    db.flush()
    maybe_close_scan(db, scan)
    db.commit()
    return c, app, scan


def _pairs(rows: list[dict[str, Any]]) -> list[tuple[str, str]]:
    return [(r["check_id"], r["confidence"]) for r in rows]


def test_a_save_sets_confidence_and_a_later_save_updates_it(db: Session) -> None:
    _, app, _ = _setup(db)
    f = db.query(Finding).filter_by(check_id="code.dependency").one()
    assert (f.confidence, f.confidence_hint) == (1, "")
    assert f.confidence_reason == "In pnpm-lock.yaml, but nothing in the app imports it."
    again = _f(
        "code.dependency",
        Severity.medium,
        Category.code,
        **LOCK,
        code_use="imported",
        imported_in=["lib/merge.ts"],
    )
    record_results(db, app, "code_scan", [again, *CODE[1:]])
    db.refresh(f)
    assert f.confidence == 3 and "imported in lib/merge.ts" in f.confidence_reason
    assert f.confidence_hint == "Not seen on the live site."
    assert f.severity == "medium"  # confidence never changes severity


def test_recompute_fills_rows_again(db: Session) -> None:
    _setup(db)
    db.execute(text("UPDATE findings SET confidence = 2, confidence_reason = ''"))
    db.commit()
    db.expire_all()
    assert recompute(db) == 8
    db.commit()
    assert recompute(db) == 0
    levels = dict(db.execute(text("SELECT check_id, confidence FROM findings")).all())
    assert levels["headers.no_https"] == 4 and levels["code.dependency"] == 1


def _migration() -> Any:
    path = Path(__file__).parent.parent / "api/migrations/versions/0068_finding_confidence.py"
    spec = importlib.util.spec_from_file_location("migration_0068", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_migration_backfill_reads_old_rows(db: Session) -> None:
    _setup(db)
    # Rows as they were before the columns had values, two with evidence no rule expects.
    db.execute(
        text("UPDATE findings SET confidence = 2, confidence_reason = '', confidence_hint = ''")
    )
    db.execute(text("UPDATE findings SET evidence = '[1, 2]' WHERE check_id = 'zap.10038'"))
    db.execute(
        text(
            'UPDATE findings SET evidence = \'{"lockfile": 7, "code_use": ["x"]}\' '
            "WHERE check_id = 'code.dependency'"
        )
    )
    db.commit()
    assert _migration().backfill(db.connection()) == 8
    db.commit()
    rows = {
        r.check_id: (r.confidence, r.confidence_reason)
        for r in db.execute(text("SELECT check_id, confidence, confidence_reason FROM findings"))
    }
    assert rows["headers.no_https"] == (4, "Read from the site's own answer.")
    assert rows["admin_panel.grafana"][0] == 3
    assert rows["zap.10038"] == (2, "ZAP reported it without a confidence.")
    assert rows["code.dependency"][0] == 2 and "the lockfile" in rows["code.dependency"][1]
    assert rows["code.secret.aws-access-token"][1].startswith("The value matches the aws access")
    assert all(reason for _, reason in rows.values())


def test_issues_order_is_severity_then_confidence(db: Session) -> None:
    c, _, _ = _setup(db)
    body = c.get("/api/issues").json()
    assert _pairs(body["items"]) == ORDER
    first = body["items"][0]
    assert first["confidence_reason"] == "Read from the site's own answer."
    assert first["confidence_hint"] == ""
    # Paging keeps the order, and a re-read gives the same one.
    page = c.get("/api/issues", params={"limit": 3, "offset": 2}).json()["items"]
    assert _pairs(page) == ORDER[2:5]
    assert _pairs(c.get("/api/issues").json()["items"]) == ORDER
    # The app sort keeps it inside each app; newest and oldest stay what the person picked.
    assert _pairs(c.get("/api/issues", params={"sort": "app"}).json()["items"]) == ORDER
    oldest = c.get("/api/issues", params={"sort": "oldest"}).json()["items"]
    assert [r["check_id"] for r in oldest][:2] == ["code.dependency", "code.pattern.sql"]
    # The download follows the list.
    rows = c.get("/api/issues/export", params={"format": "json"}).json()
    assert _pairs(rows) == ORDER
    lines = c.get("/api/issues/export", params={"format": "csv"}).text.splitlines()
    at = lines[0].split(",").index("confidence")
    assert [line.split(",")[at] for line in lines[1:3]] == ["proven", "strong"]


def test_issues_filter_by_confidence(db: Session) -> None:
    c, _, _ = _setup(db)
    weak = c.get("/api/issues", params={"confidence": "weak"}).json()
    assert _pairs(weak["items"]) == [o for o in ORDER if o[1] == "weak"]
    assert weak["total"] == 2 and weak["by_severity"] == {"critical": 1, "medium": 1}
    both = c.get("/api/issues", params={"confidence": ["proven", "Strong"]}).json()
    assert _pairs(both["items"]) == [o for o in ORDER if o[1] in ("proven", "strong")]
    mixed = c.get("/api/issues", params={"confidence": "weak", "severity": "critical"}).json()
    assert _pairs(mixed["items"]) == [("code.secret.generic-api-key", "weak")]
    assert c.get("/api/issues", params={"confidence": "sure"}).status_code == 422


def test_one_issue_and_home_carry_it(db: Session) -> None:
    c, _, _ = _setup(db)
    rows = c.get("/api/issues", params={"confidence": "strong"}).json()["items"]
    one = c.get(f"/api/issues/{rows[1]['id']}").json()
    assert one["confidence"] == "strong"
    assert one["confidence_reason"].startswith("The value matches the aws access token format")
    assert one["confidence_hint"] == "Not seen in what the live site sends to browsers."
    top = c.get("/api/home").json()["top_fixes"]
    assert [f["check_id"] for f in top] == [o[0] for o in ORDER[:3]]


def test_report_rows_counts_and_fix_first(db: Session) -> None:
    c, _, scan = _setup(db)
    r = c.get(f"/api/reports/{scan.id}").json()
    assert _pairs(r["open"]) == ORDER
    rows = [
        row
        for g in r["groups"]
        for s in [x for d in g.get("devices", []) for x in d["subgroups"]] + g.get("subgroups", [])
        for row in s["rows"]
    ]
    assert rows and all(row["confidence"] in LEVELS for row in rows)
    assert all("zap_confidence" in row for row in rows)
    for s in [x for g in r["groups"] for x in g.get("subgroups", [])]:
        got = [(row["severity"], row["confidence"]) for row in s["rows"]]
        rank = {"critical": 0, "medium": 1, "info": 2}
        level = {"proven": 0, "strong": 1, "plausible": 2, "weak": 3}
        assert got == sorted(got, key=lambda p: (rank[p[0]], level[p[1]]))
    counts = r["severity_confidence"]
    assert {k: sum(v.values()) for k, v in counts.items()} == r["severity"]
    assert counts["critical"] == {"proven": 1, "strong": 1, "plausible": 1, "weak": 1}
    assert [f["check_id"] for f in r["fix_first"]] == [o[0] for o in ORDER[:3]]


def test_mcp_issue_list_and_detail(db: Session, mcp_http: TestClient) -> None:
    c, app, _ = _setup(db)
    token = c.post("/api/mcp-tokens", json={"name": "Claude Code", "scope": "read"}).json()["token"]
    ok, out = _call(mcp_http, token, "get_issues", app_id=app.id)
    assert ok and [(i["title"], i["confidence"]) for i in out["issues"]] == ORDER
    weak = out["issues"][-1]
    assert weak["confidence_reason"] == "In pnpm-lock.yaml, but nothing in the app imports it."
    assert weak["confidence_hint"] is None
    ok, one = _call(mcp_http, token, "get_issues", issue_id=out["issues"][1]["id"])
    assert ok and one["confidence"] == "strong" and one["confidence_reason"]
