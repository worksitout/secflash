"""Tests for the Neon integration through a fake API shaped from Neon's API reference: a project
with no allowed addresses on a plan that has IP Allow (and quiet on one that hasn't), no restore
history, logical replication, an unprotected default branch on a paid plan, an organization that
doesn't require two-factor, an organization that can't be read (its plan-bound parts not read,
never guessed), paging by cursor, and that only GET is sent.

Uses: worker.jobs.cloud.neon, respx. Used by: pytest.
"""

from typing import Any

import httpx
import respx

from core.findings import Severity
from worker.jobs.cloud import neon

API = "https://console.neon.tech/api/v2"
TOKEN = "napi_secret-token-value"


def _project(pid: str, **over: Any) -> dict[str, Any]:
    settings = {
        "allowed_ips": {"ips": [], "protected_branches_only": False},
        "enable_logical_replication": False,
        "block_public_connections": False,
        **over.pop("settings", {}),
    }
    return {
        "id": pid,
        "name": f"{pid}-name",
        "org_id": "org-1",
        "history_retention_seconds": 86400,
        "settings": settings,
        **over,
    }


def _api(
    projects: list[dict[str, Any]],
    plan: str = "scale",
    mfa: bool = True,
    org_status: int = 200,
    branches: list[dict[str, Any]] | None = None,
) -> None:
    respx.get(f"{API}/projects").mock(
        return_value=httpx.Response(200, json={"projects": projects, "pagination": {}})
    )
    org = {"id": "org-1", "name": "Acme", "plan": plan, "require_mfa": mfa}
    respx.get(f"{API}/organizations/org-1").mock(
        return_value=httpx.Response(org_status, json=org if org_status == 200 else {})
    )
    main = (
        branches if branches is not None else [{"name": "main", "default": True, "protected": True}]
    )
    respx.get(url__regex=rf"{API}/projects/[^/]+/branches").mock(
        return_value=httpx.Response(200, json={"branches": main})
    )


def _ids(findings: list[Any]) -> list[str]:
    return sorted(f.check_id for f in findings)


@respx.mock
def test_open_to_all_only_where_the_plan_has_ip_allow() -> None:
    _api([_project("p1"), _project("p2", settings={"allowed_ips": {"ips": ["203.0.113.7"]}})])
    findings, data = neon.check(TOKEN)
    assert _ids(findings) == ["cloud.neon.open_to_all.p1"]
    assert findings[0].severity is Severity.medium
    assert data["plans"] == {"org-1": "scale"}


@respx.mock
def test_quiet_about_ip_allow_on_a_plan_without_it() -> None:
    _api([_project("p1")], plan="launch")
    findings, _ = neon.check(TOKEN)
    assert findings == []


@respx.mock
def test_blocked_public_connections_count_as_closed() -> None:
    _api([_project("p1", settings={"block_public_connections": True})])
    findings, _ = neon.check(TOKEN)
    assert findings == []


@respx.mock
def test_no_history_logical_replication_and_an_unprotected_default_branch() -> None:
    _api(
        [_project("p1", history_retention_seconds=0,
                  settings={"enable_logical_replication": True,
                            "allowed_ips": {"ips": ["203.0.113.7"]}})],
        branches=[{"name": "main", "default": True, "protected": False},
                  {"name": "dev", "default": False, "protected": False}],
    )  # fmt: skip
    findings, _ = neon.check(TOKEN)
    assert _ids(findings) == [
        "cloud.neon.branch_unprotected.p1",
        "cloud.neon.logical_replication.p1",
        "cloud.neon.no_history.p1",
    ]
    severity = {f.check_id: f.severity for f in findings}
    assert severity["cloud.neon.no_history.p1"] is Severity.medium
    assert severity["cloud.neon.logical_replication.p1"] is Severity.info


@respx.mock
def test_branches_are_only_read_on_a_paid_plan() -> None:
    _api(
        [_project("p1")],
        plan="free",
        branches=[{"name": "main", "default": True, "protected": False}],
    )
    findings, _ = neon.check(TOKEN)
    assert findings == []
    assert not any("/branches" in str(c.request.url) for c in respx.calls)


@respx.mock
def test_an_organization_without_required_two_factor() -> None:
    _api([_project("p1", settings={"allowed_ips": {"ips": ["203.0.113.7"]}})], mfa=False)
    findings, data = neon.check(TOKEN)
    assert _ids(findings) == ["cloud.neon.org_mfa.org-1"]
    assert data["watch"]["org.org-1.require_mfa"]["value"] == "off"


@respx.mock
def test_an_unreadable_organization_leaves_its_parts_unread() -> None:
    _api([_project("p1")], org_status=403)
    findings, data = neon.check(TOKEN)
    assert findings == []  # no plan: IP Allow and branches are never guessed
    assert data["skipped"] == [
        {
            "check": "Organization settings",
            "needs": "an organization API key",
            "ids": [
                "cloud.neon.org_mfa.",
                "cloud.neon.open_to_all.",
                "cloud.neon.branch_unprotected.",
            ],
        }
    ]


@respx.mock
def test_projects_are_read_page_by_page() -> None:
    first = [_project(f"p{n}", settings={"allowed_ips": {"ips": ["1.2.3.4"]}})
             for n in range(neon.LIMIT)]  # fmt: skip
    route = respx.get(f"{API}/projects")
    route.side_effect = [
        httpx.Response(200, json={"projects": first, "pagination": {"cursor": "c1"}}),
        httpx.Response(200, json={"projects": [_project("last")], "pagination": {}}),
    ]
    respx.get(f"{API}/organizations/org-1").mock(
        return_value=httpx.Response(200, json={"plan": "free", "require_mfa": True})
    )
    _, data = neon.check(TOKEN)
    assert len(data["projects"]) == neon.LIMIT + 1
    assert route.calls[1].request.url.params["cursor"] == "c1"


@respx.mock
def test_only_get_is_sent_and_the_key_is_not_kept() -> None:
    _api([_project("p1")])
    findings, data = neon.check(TOKEN)
    assert {c.request.method for c in respx.calls} == {"GET"}
    assert TOKEN not in str(data) + str([f.model_dump() for f in findings])
