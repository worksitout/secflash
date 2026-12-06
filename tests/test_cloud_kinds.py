"""Tests for the kind of a hosting finding (one row per kind on the Cloud page): findings of one
code share a kind, a Supabase project keeps its own, an advisor without a code goes by its name
in the check id, a result no code knows has no kind, every unit belongs to a real code,
/api/cloud sends the fields with each finding, also for results stored before they existed, and
kind_rows groups findings into the rows a card lists, as the page does (one shared fixture).

Uses: app.services.cloud_kinds, app.routes.cloud, core.codes, worker.jobs.cloud.supabase.
Used by: pytest.
"""

import json
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.models import CloudCheck
from app.services.cloud_kinds import UNITS, kind_rows, with_kind
from app.services.cloud_overview import TO_FIX
from app.services.settings import set_setting
from core.codes import by_code
from tests.helpers import client, setup_admin
from worker.jobs.cloud import supabase


def _result(check_id: str, title: str, location: str, severity: str = "medium") -> dict[str, Any]:
    return {
        "check_id": check_id,
        "category": "security",
        "severity": severity,
        "title": title,
        "location": location,
    }


def _advisor(project: str, name: str, key: str, title: str) -> dict[str, Any]:
    lint = {"name": name, "cache_key": key, "title": title, "level": "WARN"}
    return supabase._finding(project, lint).model_dump(mode="json")


DEFINER = "authenticated_security_definer_function_executable"
DEFINER_TITLE = "Signed-In Users Can Execute SECURITY DEFINER Function"


def test_findings_of_one_code_share_a_kind_named_without_the_item() -> None:
    a = with_kind(
        _result("cloud.cloudflare.dnssec_off.a.dev", "a.dev doesn't use DNSSEC", "cloudflare:a.dev")
    )
    b = with_kind(
        _result("cloud.cloudflare.dnssec_off.b.dev", "b.dev doesn't use DNSSEC", "cloudflare:b.dev")
    )
    assert a["kind"] == b["kind"] == a["code"] == "SF-CLD-309"
    assert a["kind_name"] == "DNSSEC is off"
    assert a["kind_unit"] == "domains"
    assert a["kind_where"] == ""
    other = with_kind(
        _result("cloud.cloudflare.min_tls.a.dev", "a.dev allows old TLS", "cloudflare:a.dev")
    )
    assert other["kind"] != a["kind"]


def test_a_supabase_project_keeps_its_own_kind() -> None:
    one = with_kind(_advisor("Shop", DEFINER, "f1", DEFINER_TITLE))
    two = with_kind(_advisor("Shop", DEFINER, "f2", DEFINER_TITLE))
    elsewhere = with_kind(_advisor("Blog", DEFINER, "f1", DEFINER_TITLE))
    assert one["kind"] == two["kind"] == "SF-CLD-510|supabase:Shop"
    assert elsewhere["kind"] == "SF-CLD-510|supabase:Blog"
    assert one["kind_where"] == "supabase:Shop"
    assert one["kind_name"] == "Any user can run a privileged function"
    assert one["kind_unit"] == "functions"


def test_two_advisors_under_one_code_are_one_kind() -> None:
    a = with_kind(_advisor("Shop", "rls_policy_always_true", "p1", "RLS Policy Always True"))
    b = with_kind(_advisor("Shop", "permissive_rls_policy", "p2", "Permissive RLS Policy"))
    assert a["kind"] == b["kind"] == "SF-CLD-508|supabase:Shop"


def test_an_advisor_without_a_code_goes_by_its_name_and_supabases_title() -> None:
    a = with_kind(_advisor("Shop", "brand_new_lint", "k1", "Brand New Lint"))
    b = with_kind(_advisor("Shop", "brand_new_lint", "k2", "Brand New Lint"))
    c = with_kind(_advisor("Shop", "another_lint", "k1", "Another Lint"))
    assert a["code"] == "SF-CLD-599"
    assert a["kind"] == b["kind"] == "cloud.supabase.brand_new_lint|supabase:Shop"
    assert a["kind_name"] == "Brand New Lint"
    assert a["kind_unit"] == ""
    assert c["kind"] != a["kind"]


def test_a_result_no_code_knows_has_no_kind() -> None:
    for check_id in ("cloud.hetzner.something_new.box", "kept", ""):
        out = with_kind(_result(check_id, "Something", "hetzner:box"))
        assert out["code"] and "kind" not in out
    assert "kind" not in with_kind({})


def test_every_unit_belongs_to_a_code() -> None:
    for code in UNITS:
        found = by_code(code)
        assert found is not None and not found.catch_all, code


def test_cloud_route_sends_the_kind_with_each_finding(db: Session) -> None:
    c = client()
    setup_admin(c)
    set_setting(db, "supabase_token", "t" * 40)
    # Stored as an older check wrote them: no kind fields on the rows.
    stored = [_advisor("Shop", DEFINER, f"f{n}", DEFINER_TITLE) for n in range(3)]
    stored.append(_result("cloud.supabase.odd", "Odd one", "supabase:Shop", "info"))
    db.add(CloudCheck(provider="supabase", status="done", findings=stored))
    db.commit()
    rows = {r["provider"]: r for r in c.get("/api/cloud").json()}
    findings = rows["supabase"]["findings"]
    assert [f.get("kind") for f in findings] == ["SF-CLD-510|supabase:Shop"] * 3 + [None]
    assert findings[0]["kind_name"] == "Any user can run a privileged function"
    assert findings[0]["kind_unit"] == "functions"
    assert findings[0]["title"] == f"Shop: {DEFINER_TITLE}"
    assert findings[3]["code"] == "SF-CLD-599"


ROWS_FIXTURE = Path(__file__).parents[1] / "web/src/pages/cloud/kindRows.fixture.json"
RANK = {"critical": 0, "medium": 1, "info": 2}


def test_rows_are_grouped_as_the_page_groups_them() -> None:
    """The fixture the page's kindRows test reads: the same rows, so the same count."""
    fixture = json.loads(ROWS_FIXTURE.read_text(encoding="utf-8"))
    rows = kind_rows(fixture["findings"])
    got = [
        {"count": len(row), "severity": min((f["severity"] for f in row), key=RANK.__getitem__)}
        for row in rows
    ]
    assert sorted(got, key=lambda r: (RANK[r["severity"]], -r["count"])) == fixture["rows"]
    assert sum(r["severity"] in TO_FIX for r in got) == fixture["to_fix"]
    assert kind_rows([]) == []
