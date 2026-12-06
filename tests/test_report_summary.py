"""Tests for the report's built-in summary (app.services.report_summary): an all-clean report,
fix-now issues in two groups, only Speed ran, a partial run with a firewall block, issues that came
back, known-exploited issues first, a re-check and a live report. Built from the dashboard's report
fixtures (web/src/components/report/fixtures, written by tests/test_report_scenarios.py) and from
small hand-made reports; one test checks the real report through the API.
Uses: app.services.report_summary, tests.report_scenarios, the API client. Used by: pytest.
"""

import json
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.services.report_summary import build_summary
from tests.helpers import client, setup_admin
from tests.report_scenarios import build

FIXTURES = (
    Path(__file__).resolve().parents[1] / "web" / "src" / "components" / "report" / "fixtures"
)
NAMES = {
    "security": "Security",
    "exposure": "Exposure",
    "speed": "Speed",
    "email": "Email and domain",
}
BANNED = ("AI", "!", "Luna")


def _fixture(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
    return data


def _row(code: str, sev: str, group: str, **extra: Any) -> dict[str, Any]:
    return {
        "key": code,
        "code": code,
        "id": int(code[-3:]),
        "finding_ids": [int(code[-3:])],
        "title": f"Issue {code}",
        "severity": sev,
        "group": group,
        "points": {"critical": 25, "medium": 8, "info": 1}[sev],
        "first_seen": extra.pop("first_seen", "2026-10-20T10:00:00+00:00"),
        "status": "open",
        "evidence": extra.pop("evidence", {}),
        "is_new": False,
        **extra,
    }


def _report(
    rows: list[dict[str, Any]],
    scores: dict[str, int | None],
    *,
    changes: dict[str, Any] | None = None,
    ran: list[dict[str, Any]] | None = None,
    status: str = "done",
    overall: int | None = None,
) -> dict[str, Any]:
    groups = []
    for key, score in scores.items():
        mine = [r for r in rows if r["group"] == key]
        counts = {k: sum(1 for r in mine if r["severity"] == k) for k in ("critical", "medium")}
        groups.append(
            {
                "key": key,
                "name": NAMES[key],
                "score": score,
                "counts": {**counts, "info": sum(1 for r in mine if r["severity"] == "info")},
                "subgroups": [{"rows": mine}],
            }
        )
    severity = {
        k: sum(1 for r in rows if r["severity"] == k) for k in ("critical", "medium", "info")
    }
    return {
        "scan": {"status": status, "kind": "custom"},
        "report": {"mode": "full", "title": "Report", "checks_count": 4},
        "overall": {"score": overall},
        "severity": severity,
        "groups": groups,
        "not_checked": [],
        "compact_rows": [],
        "changes": changes,
        "ran": ran or [],
    }


def _clean_words(text: str) -> None:
    for word in BANNED:
        assert word not in text, (word, text)


def test_all_clean() -> None:
    s = build_summary(_fixture("clean"))
    assert s["source"] == "built-in" and s["next_steps"] == []
    assert "Overall 100 out of 100: Security 100, Email and domain 100." in s["summary"]
    assert "Nothing needs fixing: everything this report checked passed." in s["summary"]
    assert s["not_checked"] == "Not checked in this report: Exposure and Speed."
    _clean_words(s["summary"])


def test_fix_now_in_two_groups() -> None:
    rows = [
        _row("SF-SEC-101", "critical", "security"),
        _row("SF-EXP-301", "critical", "exposure"),
        _row("SF-SEC-104", "medium", "security"),
        _row("SF-SPD-104", "medium", "speed"),
        _row("SF-SEC-109", "info", "security"),
    ]
    r = _report(rows, {"security": 42, "exposure": 70, "speed": 88}, overall=67)
    s = build_summary(r)
    text = s["summary"]
    assert text.startswith("Overall 67 out of 100: Security 42, Exposure 70, Speed 88.")
    assert (
        "2 issues need fixing now (Security 1, Exposure 1): Issue SF-SEC-101 and Issue SF-EXP-301; "
        "2 more to fix soon." in text
    )
    assert "Start with" not in text  # the issues to fix now are already named
    # Severity first, then Security before Exposure before Speed; good-to-know notes aren't steps.
    assert [x["code"] for x in s["next_steps"]] == [
        "SF-SEC-101",
        "SF-EXP-301",
        "SF-SEC-104",
        "SF-SPD-104",
    ]
    step = s["next_steps"][0]
    assert step["key"] == "SF-SEC-101" and step["group_name"] == "Security"
    assert step["finding_ids"] == [101] and step["severity"] == "critical"
    assert len(text.split(". ")) <= 4
    _clean_words(text)
    # The same as labelled lines for the dashboard's bullets, split with dots instead of commas.
    assert s["points"] == [
        {"label": "Scores", "text": "Overall 67 out of 100 · Security 42 · Exposure 70 · Speed 88"},
        {
            "label": "To fix",
            "text": "2 issues need fixing now (Security 1, Exposure 1): Issue SF-SEC-101 and "
            "Issue SF-EXP-301 · 2 more to fix soon",
        },
    ]


def test_fix_now_in_one_group_and_many() -> None:
    two = _report(
        [_row("SF-SEC-101", "critical", "security"), _row("SF-SEC-102", "critical", "security")],
        {"security": 50},
    )
    assert "2 issues need fixing now, both in Security: " in build_summary(two)["summary"]
    many = _report(
        [_row(f"SF-SEC-10{i}", "critical", "security") for i in range(1, 8)], {"security": 0}
    )
    s = build_summary(many)
    assert "7 issues need fixing now, all in Security." in s["summary"]
    assert len(s["next_steps"]) == 5 and "Start with Issue" in s["summary"]


def test_only_speed_ran() -> None:
    s = build_summary(_fixture("speed"))
    assert s["summary"].startswith("Speed scored 71 out of 100.")
    assert "2 issues need fixing soon, both in Speed." in s["summary"]
    assert s["summary"].endswith(f"({s['next_steps'][0]['code']}).")
    assert {x["group"] for x in s["next_steps"]} == {"speed"}
    nc = s["not_checked"] or ""
    assert nc.startswith("Not checked in this report: Security, Exposure, and Email and domain.")
    # The real-visitor data failure in the plain words app.services.plain_errors gave it.
    assert "Real-visitor data (Chrome UX Report) isn't turned on" in nc


def test_partial_with_firewall_block() -> None:
    s = build_summary(_fixture("full"))
    assert "Since the last report: 6 new, 2 fixed." in s["summary"]
    nc = s["not_checked"] or ""
    # Worst first; the load test the host's firewall stopped is explained.
    assert nc.startswith("Load test (Locust) was stopped, ")
    assert "Lookalike domains was cut short." in nc
    assert "Load test (Locust): Blocked by Vercel's firewall after 28 requests." in nc
    assert "Not checked in this report" not in nc  # every group ran

    failures = build_summary(_fixture("failures"))["not_checked"] or ""
    assert failures.startswith("Not checked in this report: Exposure. ")
    assert "Deep scan (ZAP full, attack mode) ran out of memory" in failures
    assert "Code (GitHub repo) needs setup" in failures
    assert "Attack surface" not in failures  # doesn't apply to this app: not a gap


def test_came_back_and_known_exploited_first() -> None:
    rows = [
        _row("SF-SEC-104", "medium", "security", first_seen="2026-10-22T10:00:00+00:00"),
        _row("SF-SEC-105", "medium", "security", first_seen="2026-10-21T10:00:00+00:00"),
        _row("SF-EXP-701", "medium", "exposure", evidence={"kev": True, "epss": 0.4}),
        _row("SF-EXP-702", "medium", "exposure", evidence={"epss": "0.9"}),
    ]
    changes = {
        "new": [],
        "fixed": [{"key": "SF-SEC-900"}],
        "came_back": [{"key": "SF-SEC-105"}, {"key": "SF-EXP-701"}],
    }
    s = build_summary(_report(rows, {"security": 84, "exposure": 80}, changes=changes, overall=82))
    assert [x["code"] for x in s["next_steps"]] == [
        "SF-EXP-701",  # known exploited
        "SF-EXP-702",  # the highest exploit odds
        "SF-SEC-104",  # then the group, then the newest
        "SF-SEC-105",
    ]
    assert s["next_steps"][0]["kev"] and s["next_steps"][1]["epss"] == 0.9
    assert s["next_steps"][3]["came_back"] and not s["next_steps"][2]["came_back"]
    assert "Since the last report: 2 came back after a fix, 1 fixed." in s["summary"]
    assert s["points"][-2:] == [
        {"label": "Since the last report", "text": "2 came back after a fix · 1 fixed"},
        {
            "label": "Start with",
            "text": "Issue SF-EXP-701 (SF-EXP-701): it is known to be exploited",
        },
    ]
    assert s["summary"].endswith(
        "Start with Issue SF-EXP-701 (SF-EXP-701): it is known to be exploited."
    )
    nothing = _report([], {"security": 100}, changes={"new": [], "fixed": [], "came_back": []})
    assert "Nothing changed since the last report." in build_summary(nothing)["summary"]


def test_recheck_and_live() -> None:
    s = build_summary(_fixture("recheck"))
    assert s["summary"].startswith("The re-check found ") and "still open" in s["summary"]
    assert [x["code"] for x in s["next_steps"]] == ["SF-EML-103"]
    assert s["not_checked"] is None  # a re-check is narrow on purpose

    live = _report([_row("SF-SEC-101", "critical", "security")], {"security": 75}, status="running")
    live["ran"] = [{"kind": "headers"}]
    out = build_summary(live)
    assert out == {
        "summary": "Report in progress: 1 of 4 checks done.",
        "next_steps": [],
        "not_checked": None,
        "source": "built-in",
    }


def test_every_report_has_it(db: Session) -> None:
    """The real report (GET /api/reports/:id) carries the built-in summary, and nothing of Luna."""
    c = client()
    setup_admin(c)
    scan = build(db, "failures")
    body = c.get(f"/api/reports/{scan.id}").json()
    s = body["summary"]
    assert s["source"] == "built-in" and "luna" not in body
    assert s["summary"].startswith("Security scored ")
    keys = {r["key"] for g in body["groups"] for sub in g.get("subgroups", []) for r in sub["rows"]}
    assert s["next_steps"] and all(x["key"] in keys for x in s["next_steps"])
    assert "Load test (Locust) was stopped" in (s["not_checked"] or "")
