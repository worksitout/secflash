"""Tests for the state formats the DOM check decodes: Next.js App Router flight data, Nuxt 3
devalue, Inertia, Livewire, Astro islands, SvelteKit fetches, Drupal settings, Ember's config
meta tag, Blazor's prerender comment, JSF/ASP.NET ViewState (prefix only), and debug or
unreleased-feature state. Harmless versions of each must stay quiet.

Uses: worker.jobs.re_exposure.dom, .decode, .dom_findings. Used by: pytest.
"""

import base64
import html as htmllib
import json
from urllib.parse import quote

from worker.jobs.re_exposure.decode import devalue, next_flight, viewstate
from worker.jobs.re_exposure.dom import summarize
from worker.jobs.re_exposure.dom_findings import findings

PAGE = "https://shop.test/"
USERS = [{"email": "ann@x.test", "role": "admin"}, {"email": "bob@x.test", "role": "user"}]


def state(html: str, extra: dict[str, object] | None = None) -> dict[str, dict[str, object]]:
    s = summarize(html, extra or {}, "shop.test")
    assert "ann@x.test" not in json.dumps(s)  # names and counts only
    return {b["name"]: b for b in s["state"]}


def attr(data: object) -> str:
    return htmllib.escape(json.dumps(data), quote=True)


def test_next_app_router_flight_data() -> None:
    rows = '1:I["123",[],"Page"]\n2:["$","div",null,{"users":' + json.dumps(USERS) + "}]\n"
    html = f"<script>self.__next_f.push([1,{json.dumps(rows)}])</script>"
    assert len(next_flight(html) or []) == 1  # the import row is skipped
    blob = state(html)["Next.js flight data"]
    assert blob["emails"] == 2 and blob["role_fields"] == ["role"]
    plain = '0:["$","main",null,{"children":"Hello"}]\n'
    assert state(f"<script>self.__next_f.push([1,{json.dumps(plain)}])</script>") == {}


def test_nuxt3_devalue_is_resolved_before_scanning() -> None:
    arr = [["ShallowReactive", 1], {"data": 2}, {"me": 3}, {"email": 4, "apiSecret": 5}]
    arr += ["ann@x.test", "a8F3k2M9q1Zx"]
    assert devalue(arr) == {"data": {"me": {"email": "ann@x.test", "apiSecret": "a8F3k2M9q1Zx"}}}
    html = f'<script type="application/json" id="__NUXT_DATA__">{json.dumps(arr)}</script>'
    assert state(html)["__NUXT_DATA__"]["secret_fields"] == ["apiSecret"]
    # Raw, the integers would have looked like data; resolved, a plain payload is quiet.
    quiet = [["ShallowReactive", 1], {"data": 2}, {"title": 3}, "Shop"]
    assert (
        state(f'<script type="application/json" id="__NUXT_DATA__">{json.dumps(quiet)}</script>')
        == {}
    )


def test_inertia_livewire_and_astro_attributes() -> None:
    user = {"two_factor_secret": "JBSWY3DPEHPK3PXP", "remember_token": "Zx81kLmn02Pq9w"}
    page = {"component": "Home", "props": {"auth": {"user": user}}}
    blob = state(f'<div id="app" data-page="{attr(page)}"></div>')["Inertia data-page"]
    assert blob["secret_fields"] == ["remember_token", "two_factor_secret"]
    snap = {"data": {"users": USERS}, "memo": {"name": "user-table"}, "checksum": "x"}
    assert state(f'<div wire:snapshot="{attr(snap)}"></div>')["Livewire wire:snapshot"]
    props = {"user": [0, {"role": [0, "admin"], "email": [0, "ann@x.test"]}]}
    island = state(f'<astro-island props="{attr(props)}"></astro-island>')["Astro island props"]
    assert island["role_fields"] == ["role"]
    assert state(f'<astro-island props="{attr({"title": [0, "Hi"]})}"></astro-island>') == {}


def test_id_less_json_scripts_sveltekit_and_drupal() -> None:
    body = json.dumps({"users": USERS})
    kit = (
        '<script type="application/json" data-sveltekit-fetched data-url="/api/admin/users">'
        + json.dumps({"status": 200, "body": body})
        + "</script>"
    )
    assert state(kit)["SvelteKit fetch /api/admin/users"]["emails"] == 2
    drupal = (
        '<script type="application/json" data-drupal-selector="drupal-settings-json">'
        '{"mymodule":{"apiSecret":"k9Lm2Pq8Zx7Wv3"}}</script>'
    )
    assert state(drupal)["drupal-settings-json"]["secret_fields"] == ["apiSecret"]


def test_ember_meta_and_blazor_comment() -> None:
    cfg = quote(json.dumps({"APP": {"stripeSecretKey": "Zk82mLq0Pw1x"}, "environment": "prod"}))
    ember = state(f'<meta name="shop/config/environment" content="{cfg}">')
    assert ember["Ember config/environment"]["secret_fields"] == ["stripeSecretKey"]
    inner = base64.b64encode(json.dumps({"users": USERS}).encode()).decode()
    outer = base64.b64encode(json.dumps({"UserList": inner}).encode()).decode()
    blazor = state(f"<!--Blazor-Server-Component-State:{outer}-->")
    assert blazor["Blazor component state"]["emails"] == 2


def test_viewstate_prefix_only() -> None:
    jsf = base64.b64encode(b"\xac\xed\x00\x05sr\x00" + b"x" * 60).decode()
    assert viewstate("javax.faces.ViewState", jsf) == "jsf"
    assert viewstate("javax.faces.ViewState", "-1234567890123456789:-987654321") is None
    asp = base64.b64encode(
        b"\xff\x01\x0f\x0f\x05\x0bCustomerName\x05\x0bAccountNumber" + b"\x00" * 30
    )
    assert viewstate("__VIEWSTATE", asp.decode()) == "aspnet_readable"
    page = f'<input type="hidden" name="javax.faces.ViewState" value="{jsf}">'
    ids = {f.check_id: f for f in findings(PAGE, summarize(page, {}, "shop.test"))}
    assert ids["re.client_view_state"].severity == "critical"


def test_debug_state_and_unreleased_flags() -> None:
    blob = json.dumps({"env": "staging", "featureFlags": {"betaCheckout": True, "darkMode": True}})
    s = summarize("", {"globals": {"__APP_STATE__": blob}}, "shop.test")
    assert s["state"] == []
    assert s["debug_state"] == [
        {"name": "__APP_STATE__", "debug": ["env=staging"], "flags": ["betaCheckout"]}
    ]
    ids = {f.check_id: f for f in findings(PAGE, s)}
    assert ids["re.dom_debug_state"].severity == "info"
    prod = json.dumps({"env": "production", "flags": {"darkMode": True}})
    assert summarize("", {"globals": {"__APP_STATE__": prod}}, "shop.test")["debug_state"] == []
