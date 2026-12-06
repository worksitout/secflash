"""re.hidden_routes drops to info when every named route redirects to a login or answers 401/403,
and stays medium when one answers with a page or can't be asked.

Uses: worker.jobs.re_exposure.route_probe. Used by: pytest.
"""

import httpx
import respx

from core.findings import Category, FindingIn, Severity
from worker.jobs.re_exposure.route_probe import lower_if_guarded

BASE = "https://shop.example"


def _finding(routes: list[str], count: int | None = None) -> FindingIn:
    return FindingIn(
        check_id="re.hidden_routes",
        category=Category.security,
        severity=Severity.medium,
        title="Private-looking routes named in JS",
        location=BASE,
        summary="The bundle lists pages that aren't meant for visitors.",
        evidence={"routes": routes, "route_count": count or len(routes)},
    )


@respx.mock
def test_guarded_routes_lower_to_info() -> None:
    respx.get(f"{BASE}/admin").mock(return_value=httpx.Response(403))
    respx.get(f"{BASE}/dashboard").mock(
        return_value=httpx.Response(302, headers={"location": "/login?next=/dashboard"})
    )
    respx.get(f"{BASE}/internal").mock(return_value=httpx.Response(401))
    with httpx.Client() as client:
        out = lower_if_guarded(client, BASE, _finding(["/admin", "/dashboard", "/internal"]))
    assert out.severity == Severity.info and "guarded" in (out.summary or "")
    assert out.evidence["probed"] == {"/admin": 403, "/dashboard": 302, "/internal": 401}  # type: ignore[index]


@respx.mock
def test_a_route_that_answers_a_page_keeps_the_finding_medium() -> None:
    respx.get(f"{BASE}/admin").mock(return_value=httpx.Response(403))
    respx.get(f"{BASE}/debug").mock(return_value=httpx.Response(200, text="ok"))
    with httpx.Client() as client:
        out = lower_if_guarded(client, BASE, _finding(["/admin", "/debug"]))
    assert out.severity == Severity.medium and out.evidence["probed"]["/debug"] == 200  # type: ignore[index]


@respx.mock
def test_other_redirects_failures_and_partial_probes_do_not_lower() -> None:
    respx.get(f"{BASE}/admin").mock(
        return_value=httpx.Response(301, headers={"location": "/admin/"})
    )
    with httpx.Client() as client:
        assert lower_if_guarded(client, BASE, _finding(["/admin"])).severity == Severity.medium
    respx.get(f"{BASE}/a").mock(side_effect=httpx.ConnectError("no"))
    with httpx.Client() as client:
        assert lower_if_guarded(client, BASE, _finding(["/a"])).severity == Severity.medium
    respx.get(f"{BASE}/b").mock(return_value=httpx.Response(403))
    with httpx.Client() as client:
        # More routes were named than listed (a cap): not all were asked, so no lowering.
        assert (
            lower_if_guarded(client, BASE, _finding(["/b"], count=40)).severity == Severity.medium
        )
