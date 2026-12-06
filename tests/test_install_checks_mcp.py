"""Database tests for the safe-installs MCP tool check_packages (app.mcptools.install_checks), over
the MCP endpoint as secflash safe and the agent hooks call it, with npm, PyPI and OSV faked by
respx (nothing else is asked): a read-only token may call it; a made-up name is blocked with the
"looks made up" reason, a look-alike that is new is blocked, a popular package is allowed, the
answer carries the facts and check_package's fields; one Activity row per call with names,
verdicts and ms only; a repeat comes from the cache without a registry request; the per-minute
cap counts calls, not packages; more than 25 packages is refused; it can't be set to Ask first;
a malicious name on the install's threat list is blocked.
Uses: fastapi.testclient, respx, tests.mcp_helpers, tests.install_fakes, app.models.
Used by: pytest (needs the test database).
"""

from collections.abc import Iterator

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.mcptools import install_checks
from app.models import Event, Threat
from app.services.mcp_tokens import PACKAGE_CALLS_PER_MINUTE
from tests import install_fakes as fake
from tests.mcp_helpers import _call, _token


@pytest.fixture(autouse=True)
def _fresh_cache() -> Iterator[None]:
    install_checks.CACHE.clear()
    yield
    install_checks.CACHE.clear()


def _events(db: Session) -> list[Event]:
    db.expire_all()
    return list(
        db.scalars(select(Event).where(Event.kind == install_checks.KIND).order_by(Event.id))
    )


def _registries(router: respx.Router) -> None:
    fake.npm_package(router, "axios")
    fake.npm_package(router, "axois", versions={"1.0.0": 5}, weekly=80)
    fake.npm_missing(router, "react-super-forms-helper")
    fake.osv_clean(router)


@respx.mock(assert_all_called=False)
def test_a_command_is_checked_in_one_call(
    db: Session, mcp_http: TestClient, respx_mock: respx.Router
) -> None:
    _registries(respx_mock)
    _, token, token_id = _token("read")
    ok, out = _call(
        mcp_http,
        token,
        "check_packages",
        ecosystem="npm",
        packages=[
            {"name": "axios", "version": "1.2.0"},
            {"name": "axois"},
            {"name": "react-super-forms-helper"},
        ],
    )
    assert ok, out
    assert out["verdict"] == "block" and out["ecosystem"] == "npm"
    by = {p["name"]: p for p in out["packages"]}
    assert by["axios"]["verdict"] == "allow" and by["axios"]["facts"]["popular"] is True
    assert by["axois"]["verdict"] == "block"
    assert by["axois"]["facts"]["lookalike_of"] == "axios"
    made_up = by["react-super-forms-helper"]
    assert made_up["verdict"] == "block" and "looks made up" in made_up["reasons"][0]["text"]
    assert {"advisories", "malicious", "lowest_fixing_version"} <= set(by["axios"])
    (event,) = _events(db)
    assert event.actor == "mcp" and "axois" in event.message
    assert set(event.data) == {"token_id", "ecosystem", "packages", "ms", "cached"}
    assert event.data["token_id"] == token_id
    assert event.data["packages"] == [
        {"name": "axios", "verdict": "allow"},
        {"name": "axois", "verdict": "block"},
        {"name": "react-super-forms-helper", "verdict": "block"},
    ]
    # The same command again comes from the day's cache: no registry is asked.
    asked = respx_mock.calls.call_count
    ok, again = _call(
        mcp_http, token, "check_packages", ecosystem="npm", packages=[{"name": "axois"}]
    )
    assert ok and again["packages"][0]["cached"] is True
    assert respx_mock.calls.call_count == asked
    assert _events(db)[-1].data["cached"] == 1


@respx.mock(assert_all_called=False)
def test_a_name_on_the_threat_list_is_blocked(
    db: Session, mcp_http: TestClient, respx_mock: respx.Router
) -> None:
    _registries(respx_mock)
    db.add(
        Threat(
            ref="MAL-2026-0042",
            kind="malicious",
            title="Malicious code in axios",
            severity="critical",
            packages=[{"ecosystem": "npm", "name": "axios", "fixed": []}],
        )
    )
    db.commit()
    _, token, _ = _token("read")
    ok, out = _call(
        mcp_http, token, "check_packages", ecosystem="npm", packages=[{"name": "axios"}]
    )
    assert ok and out["verdict"] == "block"
    assert "MAL-2026-0042" in out["packages"][0]["reasons"][0]["text"]


@respx.mock(assert_all_called=False)
def test_the_cap_counts_calls_not_packages(
    db: Session, mcp_http: TestClient, respx_mock: respx.Router
) -> None:
    _registries(respx_mock)
    _, token, _ = _token("read")
    many = [{"name": "axios"}, {"name": "axois"}]
    for _ in range(PACKAGE_CALLS_PER_MINUTE):
        assert _call(mcp_http, token, "check_packages", ecosystem="npm", packages=many)[0]
    ok, msg = _call(mcp_http, token, "check_packages", ecosystem="npm", packages=many)
    assert not ok and "last minute" in msg
    assert len(_events(db)) == PACKAGE_CALLS_PER_MINUTE


def test_input_limits_and_ask_first(db: Session, mcp_http: TestClient) -> None:
    c, token, token_id = _token("read")
    too_many = [{"name": f"p{i}"} for i in range(install_checks.MAX_PACKAGES + 1)]
    ok, _msg = _call(mcp_http, token, "check_packages", ecosystem="npm", packages=too_many)
    assert not ok
    ok, msg = _call(mcp_http, token, "check_packages", ecosystem="cobol", packages=[{"name": "x"}])
    assert not ok and "Unknown ecosystem" in msg
    r = c.patch(
        f"/api/mcp-tokens/{token_id}",
        json={"scope": "custom", "modes": {"get_apps": "allow", "check_packages": "ask"}},
    )
    assert r.status_code in (400, 422), r.text
    assert _events(db) == []
