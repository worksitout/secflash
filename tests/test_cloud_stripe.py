"""Tests for the Stripe integration through a fake API shaped from Stripe's API reference: an
endpoint that gets every event, one on plain HTTP, a test-mode endpoint aimed at an app in
SecFlash (and a live one that isn't flagged for it), disabled endpoints left alone, the query
string of an address never kept, paging with starting_after, the setting that only takes a
restricted key, and that only GET is sent.

Uses: worker.jobs.cloud.stripe, app.services.settings, respx. Used by: pytest.
"""

from typing import Any

import httpx
import pytest
import respx

from app.services.settings import SettingInvalid, check_value
from core.findings import Severity
from worker.jobs.cloud import stripe

API = "https://api.stripe.com/v1/webhook_endpoints"
LIVE = "rk_live_0123456789abcdefSECRET"
TEST = "rk_test_0123456789abcdefSECRET"


def _endpoint(eid: str, url: str, events: list[str], live: bool = True, **over: Any) -> dict:
    return {
        "id": eid,
        "object": "webhook_endpoint",
        "url": url,
        "enabled_events": events,
        "livemode": live,
        "status": "enabled",
        **over,
    }


def _api(endpoints: list[dict[str, Any]]) -> None:
    respx.get(API).mock(
        return_value=httpx.Response(200, json={"data": endpoints, "has_more": False})
    )


def _ids(findings: list[Any]) -> list[str]:
    return sorted(f.check_id for f in findings)


@respx.mock
def test_every_event_and_plain_http() -> None:
    _api(
        [
            _endpoint("we_all", "https://shop.example/hooks/stripe", ["*"]),
            _endpoint("we_http", "http://shop.example/hooks", ["charge.succeeded"], live=False),
            _endpoint("we_ok", "https://shop.example/hooks", ["checkout.session.completed"]),
            _endpoint("we_off", "http://old.example/hooks", ["*"], status="disabled"),
        ]
    )
    findings, data = stripe.check(LIVE, set())
    assert _ids(findings) == ["cloud.stripe.all_events.we_all", "cloud.stripe.plain_http.we_http"]
    severity = {f.check_id: f.severity for f in findings}
    assert severity["cloud.stripe.plain_http.we_http"] is Severity.medium
    assert severity["cloud.stripe.all_events.we_all"] is Severity.info
    assert data["mode"] == "live" and len(data["endpoints"]) == 4


@respx.mock
def test_a_test_mode_webhook_aimed_at_an_app_in_secflash() -> None:
    _api(
        [
            _endpoint("we_test", "https://www.shop.example/hooks", ["a.b"], live=False),
            _endpoint("we_staging", "https://staging.example/hooks", ["a.b"], live=False),
            _endpoint("we_live", "https://shop.example/hooks", ["a.b"], live=True),
        ]
    )
    findings, data = stripe.check(TEST, {"shop.example"})
    assert _ids(findings) == ["cloud.stripe.test_to_app.we_test"]
    assert findings[0].evidence == {"url": "https://www.shop.example/hooks", "mode": "test"}
    assert data["mode"] == "test"


@respx.mock
def test_a_token_in_the_address_is_never_kept() -> None:
    _api([_endpoint("we_1", "https://shop.example/hook?token=abc123#x", ["*"])])
    findings, data = stripe.check(LIVE, set())
    kept = str([f.model_dump() for f in findings]) + str(data)
    assert "abc123" not in kept and "https://shop.example/hook" in kept
    assert LIVE not in kept


@respx.mock
def test_endpoints_are_read_page_by_page() -> None:
    route = respx.get(API)
    route.side_effect = [
        httpx.Response(200, json={"data": [_endpoint("we_1", "https://a.example/h", ["x"])],
                                  "has_more": True}),
        httpx.Response(200, json={"data": [_endpoint("we_2", "https://b.example/h", ["*"])],
                                  "has_more": False}),
    ]  # fmt: skip
    findings, _ = stripe.check(LIVE, set())
    assert _ids(findings) == ["cloud.stripe.all_events.we_2"]
    assert route.calls[1].request.url.params["starting_after"] == "we_1"
    assert {c.request.method for c in respx.calls} == {"GET"}


def test_the_setting_only_takes_a_restricted_key() -> None:
    check_value("stripe_key", LIVE)
    check_value("stripe_key", TEST)
    check_value("stripe_key", "")  # clearing it is always allowed
    for wrong in ("sk_live_0123456789abcdef", "pk_live_0123456789abcdef", "whatever"):
        with pytest.raises(SettingInvalid) as error:
            check_value("stripe_key", wrong)
        assert "restricted key" in str(error.value) and wrong not in str(error.value)
