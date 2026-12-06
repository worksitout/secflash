"""Tests for facts about the host (core.host_facts): Nuclei's info-level detect templates are facts,
not issues; its missing-headers template repeats our headers check. In the report they sit in one
"What we saw about the host" list under Firewall and hosting, never as rows, never in New, and
never in the score or the open counts; Nuclei no longer runs the duplicate template.

Uses: core.host_facts, tests.report_scenarios, worker.jobs.security.exposed, the API client.
Used by: pytest.
"""

import pytest
from sqlalchemy.orm import Session

from core.host_facts import is_duplicate, is_host_fact, is_issue
from tests.helpers import client, setup_admin
from tests.report_scenarios import build
from worker.jobs.security.nuclei import nuclei_command

LIVE_FACTS = [
    "tls-version",
    "spf-record-detect",
    "txt-fingerprint",
    "txt-service-detect",
    "mx-fingerprint",
    "nameserver-fingerprint",
    "ssl-issuer",
    "ssl-dns-names",
    "dmarc-detect",
]


@pytest.mark.parametrize("template", LIVE_FACTS)
def test_detect_templates_are_facts(template: str) -> None:
    assert is_host_fact(f"nuclei.{template}", "info")
    assert not is_issue(f"nuclei.{template}", "info")


def test_what_stays_an_issue() -> None:
    assert is_issue("nuclei.git-config", "info")  # a real leak, even at info
    assert is_issue("nuclei.wordpress-detect", "medium")  # not info: an issue
    assert is_issue("headers.csp_missing", "info")
    assert is_duplicate("nuclei.http-missing-security-headers")
    assert not is_issue("nuclei.http-missing-security-headers", "info")


def test_nuclei_skips_the_duplicate_template(monkeypatch: pytest.MonkeyPatch) -> None:
    cmd = nuclei_command("https://example.com", "/t", "/o")
    assert cmd[cmd.index("-eid") + 1] == "http-missing-security-headers"


def test_report_shows_facts_apart(db: Session) -> None:
    c = client()
    setup_admin(c)
    scan = build(db, "full")
    r = c.get(f"/api/reports/{scan.id}").json()
    sec = r["groups"][0]
    rows = [x for s in sec["subgroups"] for x in s["rows"]]
    assert not any(x["check_id"].startswith("nuclei.") for x in rows)
    hosting = next(s for s in sec["subgroups"] if s["number"] == 300)
    assert [f["title"] for f in hosting["facts"]] == [
        "Detect SSL Certificate Issuer",
        "SPF Record - Detection",
    ]
    assert hosting["facts"][1]["values"] == ["v=sp…all"]
    new = [c["title"] for c in r["changes"]["new"]]
    assert "SPF Record - Detection" not in new and "HTTP Missing Security Headers" not in new
    # Not in the score or the counts: the security score matches the issues alone.
    summary = c.get(f"/api/apps/{r['app']['id']}/summary").json()
    # r["open"] still lists every open finding (MCP), the 2 facts and the duplicate among them.
    assert sum(summary["open_issues"].values()) == len(r["open"]) - 3
