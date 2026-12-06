"""Tests for the report in eight scenarios (tests/report_scenarios.py): which groups, tabs and
sections each one gets. With SECFLASH_WRITE_REPORT_FIXTURES=1 each report is also written to
web/src/components/report/fixtures/<name>.json for the dashboard's tests and screenshots.

Uses: tests.report_scenarios, the API client. Used by: pytest.
"""

import json
import os
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.orm import Session

from tests.helpers import client, setup_admin
from tests.report_scenarios import SCENARIOS, build

OUT = Path(__file__).resolve().parents[1] / "web" / "src" / "components" / "report" / "fixtures"


def _report(db: Session, name: str) -> dict[str, Any]:
    c = client()
    setup_admin(c)
    scan = build(db, name)
    r = c.get(f"/api/reports/{scan.id}")
    assert r.status_code == 200, r.text
    data: dict[str, Any] = r.json()
    if os.environ.get("SECFLASH_WRITE_REPORT_FIXTURES") == "1":
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / f"{name}.json").write_text(
            json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    return data


def _ran(r: dict[str, Any]) -> dict[str, str]:
    return {x["kind"]: x["outcome"]["kind"] for x in r["ran"]}


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_scenario(db: Session, name: str) -> None:
    r = _report(db, name)
    groups = [g["key"] for g in r["groups"]]
    if name == "full":
        assert groups == ["security", "exposure", "speed", "email"] and r["previous"]
        assert r["changes"]["fixed"] and r["overall"]["delta"] is not None
        assert r["changes"]["came_back"] == [] and all(c["key"] for c in r["changes"]["new"])
        speed = r["groups"][2]
        assert [d["key"] for d in speed["devices"]] == ["mobile", "desktop"]
        assert [s["number"] for s in speed["shared"]] == [500]
        sec_rows = [x["code"] for s in r["groups"][0]["subgroups"] for x in s["rows"]]
        assert "SF-SEC-623" not in sec_rows  # ZAP's nosniff joined the headers row
        assert r["host_block"]["check"] == "load_test"
        assert _ran(r)["load_test"] == "blocked" and _ran(r)["lookalike"] == "partial"
    elif name == "basics":
        assert groups == ["security", "email"] and r["report"]["mode"] == "full"
        assert {g["key"] for g in r["not_checked"]} == {"exposure", "speed"}
    elif name == "speed":
        assert groups == ["speed"] and r["report"]["mode"] == "full"
        assert [d["key"] for d in r["groups"][0]["devices"]] == ["mobile"]
        subs = {s["number"]: s for s in r["groups"][0]["devices"][0]["subgroups"]}
        assert subs[100]["outcome"] is None  # the CrUX failure isn't Performance's
        crux = subs[400]["outcome"]
        assert crux["kind"] == "partial" and crux["note"].startswith("Real-visitor data")
        assert crux["action"]["href"].endswith("chromeuxreport.googleapis.com")
    elif name == "zap":
        assert groups == ["security"]
        assert [s["number"] for s in r["groups"][0]["subgroups"]] == [600]
    elif name == "recheck":
        assert r["report"]["mode"] == "compact" and r["report"]["title"] == "Re-check: still open"
        assert [x["code"] for x in r["compact_rows"]] == ["SF-EML-103"]
    elif name == "first":
        assert r["previous"] is None and r["changes"] is None and r["overall"]["delta"] is None
    elif name == "clean":
        assert not r["fix_first"] and r["severity"] == {"critical": 0, "medium": 0, "info": 0}
        assert all(g["clean"] for g in r["groups"])
    elif name == "failures":
        kinds = _ran(r)
        assert kinds == {
            "headers": "done",
            "lookalike": "partial",
            "speed": "setup",
            "load_test": "blocked",
            "zap_full": "crashed",
            "api_test": "crashed",
            "code_scan": "setup",
            "attack_surface": "not_applicable",
        }
        assert next(g for g in r["groups"] if g["key"] == "speed")["score"] is None
