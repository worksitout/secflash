"""Tests for the customer version of a report against the dashboard's large fixture (a 16-check
scan shaped like a real one, with made-up names): it carries the scores, the counts, what was
checked and how each check ended, and nothing that was found: no finding title, location, path,
address, version, evidence, error note or secret, and none of the app's settings. Plus the
numbers-only summary and a report with a critical issue, which is counted and never named.

The customer version of that fixture is also what the dashboard's own tests show
(web/src/pages/render/fixtures/customer.json); a test here fails when it drifts, and
SECFLASH_WRITE_REPORT_FIXTURES=1 writes it again.

Uses: app.services.report_customer, web/src/components/report/fixtures/large.json.
Used by: pytest.
"""

import json
import os
import re
from pathlib import Path
from typing import Any

from app.services.report_customer import customer_view
from app.services.report_summary import build_summary

WEB = Path(__file__).parent.parent / "web/src"
FIXTURE = WEB / "components/report/fixtures/large.json"
WEB_FIXTURE = WEB / "pages/render/fixtures/customer.json"
# The only keys the customer version may have, at any depth.
ALLOWED_KEYS = {
    *("app", "name", "host", "report", "id", "kind_label", "started_at", "finished_at", "attack"),
    *("overall", "score", "groups_counted", "groups_total", "severity", "critical", "medium"),
    *("info", "groups", "key", "blurb", "counts", "passed_count", "parts", "state", "label"),
    *("not_checked", "checks", "outcome", "outcome_label", "summary"),
    # How many issues are at each confidence level, per severity: numbers only.
    *("severity_confidence", "proven", "strong", "plausible", "weak"),
}

# What a finding holds about the thing found: what it is, where, what was seen and how to fix it.
FOUND = (
    *("title", "summary", "location", "where", "locations", "found", "evidence", "evidence_text"),
    *("fix", "check_id", "code", "code_name", "key", "preset", "also_found_by"),
)


def _report() -> dict[str, Any]:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def _strings(node: Any) -> list[str]:
    """Every string in a JSON value, keys left out."""
    if isinstance(node, str):
        return [node]
    if isinstance(node, dict):
        return [s for v in node.values() for s in _strings(v)]
    if isinstance(node, list):
        return [s for v in node for s in _strings(v)]
    return []


def _keys(node: Any) -> set[str]:
    if isinstance(node, dict):
        return set(node) | {k for v in node.values() for k in _keys(v)}
    if isinstance(node, list):
        return {k for v in node for k in _keys(v)}
    return set()


def _rows(report: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for g in report["groups"]:
        subs = [s for d in g.get("devices") or [] for s in d["subgroups"]]
        for s in subs + (g.get("subgroups") or []) + (g.get("shared") or []):
            rows += s["rows"]
    return rows


def test_fixture_is_the_real_thing() -> None:
    """The test below only means something if the fixture holds what must stay out."""
    report = _report()
    rows = _rows(report)
    assert len(rows) > 30
    assert any(r["evidence_text"] for r in rows)
    assert any("/" in loc for r in rows for loc in r["locations"])


def _planted(report: dict[str, Any]) -> dict[str, Any]:
    """The fixture has no outdated library or leaked key, so one of each is planted."""
    row = {
        **_rows(report)[0],
        "key": "SF-SEC-401",
        "code": "SF-SEC-401",
        "title": "jquery 1.12.4 has known holes",
        "location": "https://example-shop.com/static/js/vendor.8f3a.js",
        "where": "https://example-shop.com/static/js/vendor.8f3a.js",
        "locations": ["https://example-shop.com/static/js/vendor.8f3a.js"],
        "found": "Stripe live key sk_live_51Hx… in the bundle",
        "evidence": {"version": "1.12.4", "match": "sk_live_51Hx…9fQ2", "server": "nginx/1.18.0"},
        "evidence_text": "Version: 1.12.4\nKey: sk_live_51Hx…9fQ2\nServer: nginx/1.18.0",
    }
    report["groups"][0]["subgroups"][0]["rows"].append(row)
    return report


def test_customer_version_carries_nothing_that_was_found() -> None:
    report = _planted(_report())
    out = customer_view(report)
    text = json.dumps(out, ensure_ascii=False)
    for secret in ("1.12.4", "sk_live", "nginx", "vendor.8f3a", "jquery", "/static"):
        assert secret not in text, secret
    assert _keys(out) <= ALLOWED_KEYS, _keys(out) - ALLOWED_KEYS
    # The product's own fixed words (check and part names, the site's host) are the only text;
    # with them taken out, nothing a finding holds may be left.
    own = [c["label"] for c in out["checks"]] + [
        p["name"] for g in out["groups"] for p in g["parts"]
    ]
    own += [g["blurb"] for g in out["groups"]] + [out["app"]["host"]]
    rest = text
    for words in sorted(own, key=len, reverse=True):
        rest = rest.replace(words, "")
    # Nothing from any finding: its title, where it is, what was seen, the fix, ids and facts.
    banned: set[str] = set()
    for row in _rows(report) + report["fix_first"] + report["open"] + report["compact_rows"]:
        banned |= {s for k in FOUND for s in _strings(row.get(k)) if len(s) >= 6}
    for g in report["groups"]:
        subs = [s for d in g.get("devices") or [] for s in d["subgroups"]]
        for s in subs + (g.get("subgroups") or []) + (g.get("shared") or []):
            banned |= {x for x in _strings(s.get("facts") or []) if len(x) >= 6}
            banned |= {x for x in s.get("passed") or [] if len(x) >= 6}
            banned |= {x for x in _strings(s.get("sbom") or {}) if len(x) >= 6}
        banned |= {p["url"] for p in g.get("pages") or []}
    leaked = sorted(s for s in banned if s in rest)
    assert not leaked, leaked[:10]
    # No error notes or progress lines from the checks (they quote hosts, branches, counts).
    for line in report["ran"]:
        for s in (line["note"], line["outcome"]["note"], line["outcome"]["progress"]):
            assert not s or s not in text, s
    assert "Git clone failed" not in text and "chromeuxreport" not in text
    # None of the app's settings: repo, test login, pages, scope.
    assert report["app"]["repo"] not in text
    assert report["app"]["test_login_user"] not in text
    assert "node_modules" not in text
    # No address with a path, no URL at all, no version number, no next steps, no codes.
    strings = [s for s in _strings(out) if s not in (out["report"].values())]
    assert not any("://" in s or re.search(r"/\w", s) for s in strings), strings
    assert not any(re.search(r"\d+\.\d+", s) for s in strings)
    assert not re.search(r"SF-(SEC|EXP|SPD|EML)-\d", text)
    assert "next_steps" not in text and "Start with" not in text


def test_customer_version_says_what_ran_and_what_did_not() -> None:
    report = _report()
    out = customer_view(report)
    assert out["app"] == {"name": "example-shop.com", "host": "example-shop.com"}
    assert out["report"]["id"] == "SF-R-0002"
    assert out["report"]["started_at"] == report["report"]["started_at"]
    assert out["overall"] == {"score": 76, "groups_counted": 4, "groups_total": 4}
    assert out["severity"] == {"critical": 0, "medium": 7, "info": 29}
    assert [(g["name"], g["score"]) for g in out["groups"]] == [
        ("Security", 56),
        ("Exposure", 77),
        ("Speed", 82),
        ("Email and domain", 89),
    ]
    assert out["groups"][0]["counts"] == {"critical": 0, "medium": 2, "info": 20}
    security = {p["name"]: p for p in out["groups"][0]["parts"]}
    assert security["Security headers"] == {
        "name": "Security headers",
        "state": "checked",
        "label": "Checked",
    }
    # A check that crashed is said so, in its short label only.
    assert security["Code"]["state"] == "crashed" and security["Code"]["label"] == "Crashed"
    # Each Speed part once, though the report holds it per device.
    speed = [p["name"] for p in out["groups"][2]["parts"]]
    assert len(speed) == len(set(speed))
    # Every check that ran, with how it ended.
    assert len(out["checks"]) == len(report["ran"]) == 16
    by_label = {c["label"]: c for c in out["checks"]}
    assert by_label["Security headers"]["outcome"] == "done"
    assert by_label["Load test (Locust)"] == {
        "label": "Load test (Locust)",
        "attack": True,
        "outcome": "blocked",
        "outcome_label": "Stopped",
    }
    assert by_label["Code (GitHub repo)"]["outcome_label"] == "Crashed"


def test_summary_is_numbers_only_and_never_says_safe() -> None:
    report = _report()
    out = customer_view(report)
    assert out["summary"] == [
        "Overall 76 out of 100: Security 56, Exposure 77, Speed 82, Email and domain 89.",
        "Nothing needs fixing now; 7 issues need fixing soon "
        "(Security 2, Exposure 2, Speed 2, Email and domain 1).",
        "Since the last report: 25 new, 4 fixed.",
    ]
    assert not re.search(r"\b(safe|secure|protected|certified)\b", json.dumps(out).lower())


def test_a_critical_issue_is_counted_and_never_named() -> None:
    report = _report()
    row = _rows(report)[0]
    row["severity"] = "critical"
    report["severity"] = {"critical": 1, "medium": 6, "info": 29}
    report["groups"][0]["counts"]["critical"] = 1
    # The dashboard's own summary names it; the customer's doesn't.
    assert row["title"] in build_summary(report)["summary"]
    out = customer_view(report)
    assert row["title"] not in json.dumps(out)
    assert out["summary"][1].startswith("1 issue needs fixing now, in Security; ")


def test_a_repo_only_app_shows_no_repo() -> None:
    report = _report()
    report["app"].update({"url": None, "host": None, "name": "Shop backend"})
    out = customer_view(report)
    assert out["app"] == {"name": "Shop backend", "host": ""}
    assert "example/shop" not in json.dumps(out)


def test_the_dashboards_fixture_is_what_the_api_builds() -> None:
    text = json.dumps(customer_view(_report()), indent=2, ensure_ascii=False) + "\n"
    if os.environ.get("SECFLASH_WRITE_REPORT_FIXTURES") == "1":
        WEB_FIXTURE.write_text(text, encoding="utf-8", newline="\n")
    assert json.loads(WEB_FIXTURE.read_text(encoding="utf-8")) == json.loads(text), (
        "run this test with SECFLASH_WRITE_REPORT_FIXTURES=1 to write the fixture again"
    )
