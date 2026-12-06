"""Tests for the RE parser: API calls (fetch, axios-style, XMLHttpRequest, $.ajax, WebSocket) and
routes, with URLs rebuilt from string joins, templates and one-letter variables the way minifiers
leave them, and the parser's routes feeding the hidden-routes check.

Uses: worker.jobs.re_exposure.parse, .script_text. Used by: pytest.
"""

from worker.jobs.re_exposure.parse import extract
from worker.jobs.re_exposure.script_text import is_private_path, private_routes

# esbuild --minify output of a small app: API base and secret renamed to one letter.
MINIFIED = (
    'var r="https://staging-api.acme-shop.com/v1",i=[{path:"/",component:"Home"},'
    '{path:"/admin/users",component:"AdminUsers"}];async function p(e,n){let t=JSON.stringify(e);'
    'return(await fetch(r+"/orders",{method:"POST",body:t})).json()}'
    'async function g(){return fetch("/api/admin/export-all-users")}'
)


def test_minified_calls_and_routes() -> None:
    out = extract(MINIFIED)
    assert out["endpoints"] == [
        {"method": "POST", "url": "https://staging-api.acme-shop.com/v1/orders"},
        {"method": "GET", "url": "/api/admin/export-all-users"},
    ]
    assert out["routes"] == ["/admin/users"]


def test_every_kind_of_call() -> None:
    js = (
        'var o="https://api.acme.test";const B=`${o}/api/v2`;'
        "function q(e){return n.post(`${B}/users/${e}/role`,{a:1})}"
        'var x=new XMLHttpRequest;x.open("PUT","/api/items/"+id);'
        '$.ajax({url:"/legacy/save.php",type:"post"});'
        'new WebSocket("wss://"+location.host+"/live");'
        't({url:"/api/x",method:"delete"});m.get("plain words")'
    )
    assert extract(js)["endpoints"] == [
        {"method": "POST", "url": "https://api.acme.test/api/v2/users/{x}/role"},
        {"method": "PUT", "url": "/api/items/{x}"},
        {"method": "POST", "url": "/legacy/save.php"},
        {"method": "WS", "url": "wss://{x}/live"},
        {"method": "DELETE", "url": "/api/x"},
    ]


def test_a_reused_name_is_not_trusted() -> None:
    # Minifiers reuse "o" in another scope: which value a use means is unknown, so it's a hole.
    js = 'var o="https://a.test";function f(){var o="https://b.test";return fetch(o+"/x")}'
    assert extract(js)["endpoints"] == [{"method": "GET", "url": "{x}/x"}]


def test_broken_code_still_parses() -> None:
    assert extract('fetch("/api/ok"); function (( {')["endpoints"] == [
        {"method": "GET", "url": "/api/ok"}
    ]


def test_parsed_paths_feed_hidden_routes() -> None:
    assert is_private_path("https://x.test/api/v1/admin/users/{x}")
    assert not is_private_path("/api/administrators-guide")
    revealed = extract('fetch("/v1/ops/flags");const r=[{path:"/settings/staff/new"}]')
    assert private_routes("", revealed) == ["/settings/staff/new", "/v1/ops/flags"]
