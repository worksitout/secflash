"""Tests for the logged-in visit's pure parts: the deny-list, which addresses look like one
account's own, answers compared without being kept, kinds of personal data counted, the verdict
on a replayed address, and the headers a request "as account B" carries. No browser, no network.

Uses: worker.jobs.access (rules, body, personal, verdict, replay, guard, visit),
app.services.test_accounts. Used by: pytest.
"""

import json

import pytest

from app.services.test_accounts import Account
from worker.jobs.access import body as bodies
from worker.jobs.access.guard import Seen
from worker.jobs.access.personal import kinds
from worker.jobs.access.replay import (
    can_ask_as,
    candidates,
    cookie_header,
    headers_as,
    own_host,
)
from worker.jobs.access.rules import denied, denied_url, specific, template
from worker.jobs.access.verdict import (
    NO_LOGIN,
    NOT_ASKED,
    OTHER_ACCOUNT,
    REFUSED,
    SAME_FOR_ALL,
    UNSTABLE,
    WORTH_A_LOOK,
    Asked,
    Candidate,
    has_equivalent,
    judge,
    jwt_values,
    marker_in,
    markers,
)
from worker.jobs.access.visit import AccountVisit

A_EMAIL = "alice.tester@secflash.test"
B_EMAIL = "bob.tester@secflash.test"


def _seen(url: str, body: object, sent: dict[str, str] | None = None, status: int = 200) -> Seen:
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    return Seen(url, status, "application/json", False, raw, sent or {}, {})


@pytest.mark.parametrize(
    "url",
    [
        "https://app.test/logout",
        "https://app.test/account/sign-out",
        "https://app.test/users/7/delete",
        "https://app.test/api/subscription/cancel?now=1",
        "https://app.test/newsletter/unsubscribe",
        "https://app.test/cart/checkout",
        "https://app.test/billing/pay",
        "https://app.test/api/items?action=remove",
        "https://app.test/Log%20Out",
    ],
)
def test_deny_list_addresses(url: str) -> None:
    assert denied_url(url)


def test_deny_list_leaves_ordinary_addresses_and_the_host_name() -> None:
    assert not denied_url("https://app.test/orders/12")
    assert not denied_url("https://checkout.example/orders")  # a word in the host doesn't count
    assert denied("Sign out everywhere") == "signout"
    assert not denied("My orders")


def test_addresses_that_look_like_one_accounts() -> None:
    assert specific("https://app.test/api/orders/1001", []) == "id"
    assert specific("https://app.test/u/0a1b2c3d-1111-4a4a-8b8b-aaaaaaaaaaaa", []) == "uuid"
    supabase = "https://x.supabase.co/rest/v1/todos?user_id=eq.0a1b2c3d-1111-4a4a-8b8b-aaaaaaaaaaaa"
    assert specific(supabase, []) == "uuid"
    assert specific("https://app.test/api/items?page=2", []) == ""  # a page number isn't an ID
    assert specific("https://app.test/api/items?user_id=42", []) == "id"
    assert specific("https://app.test/api/me", []) == ""
    assert specific("https://app.test/api/mail?to=alice.tester%40secflash.test", [A_EMAIL])


def test_template_makes_two_accounts_addresses_comparable() -> None:
    a = template("https://app.test/api/orders/1001?expand=1")
    assert a == template("https://app.test/api/orders/2002?expand=1")
    assert a != template("https://app.test/api/invoices/1001?expand=1")


def test_same_answer_ignores_key_order_and_a_changing_token() -> None:
    assert bodies.same(b'{"a": 1, "b": [1, 2]}', b'{"b":[1,2],"a":1}', "application/json")
    assert not bodies.same(b'{"id": 1, "email": "a@x.test"}', b'{"id": 2, "email": "b@x.test"}')
    page = "<p>" + " ".join(f"word{i}" for i in range(300)) + "</p><input value='{}'>"
    assert bodies.same(page.format("csrf-111").encode(), page.format("csrf-222").encode())
    assert not bodies.same(page.format("x").encode(), b"<p>Sign in</p>")


def test_what_counts_as_data_and_the_fingerprint() -> None:
    assert bodies.is_data("application/json", "/api/orders/1", b'{"id": 1, "items": ["book"]}')
    assert not bodies.is_data("application/json", "/api/orders", b"[]")
    assert not bodies.is_data("application/javascript", "/app.js", b"x" * 100)
    assert not bodies.is_data("text/plain", "/static/logo.svg", b"x" * 100)
    one = bodies.fingerprint(b"salt-1", b'{"a": 1, "b": 2}')
    assert one == bodies.fingerprint(b"salt-1", b'{"b":2,"a":1}')
    assert one != bodies.fingerprint(b"salt-2", b'{"a": 1, "b": 2}')  # another run, another hash


def test_personal_data_is_counted_by_kind_only() -> None:
    text = json.dumps(
        {
            "users": [{"email": "a@x.test"}, {"email": "b@x.test"}, {"email": "a@x.test"}],
            "phone": "+34 600 123 456",
            "iban": "ES91 2100 0418 4502 0005 1332",
            "version": "1.2.3.4",
            "logo": "logo@2x.png",
        }
    )
    assert kinds(text) == {"email": 2, "phone": 1, "iban": 1}
    assert kinds("nothing personal here, order 600123456") == {}


def test_markers_come_from_the_settings_and_the_token_minus_what_both_have() -> None:
    claims = '{"sub":"0a1b2c3d-1111-4a4a-8b8b-aaaaaaaaaaaa","email":"alice.tester@secflash.test"}'
    import base64

    token = "e30." + base64.urlsafe_b64encode(claims.encode()).decode().rstrip("=") + ".sig"
    assert jwt_values(f"Bearer {token}")["user_id:sub"].startswith("0a1b2c3d")
    assert jwt_values("Bearer not-a-token") == {}
    found = markers([A_EMAIL], [f"Bearer {token}"], {B_EMAIL})
    assert {k.kind for k in found} == {"email", "user_id"}
    assert marker_in(b'{"owner": "Alice.Tester@secflash.test"}', found) == "email"
    assert marker_in(b'{"owner": "someone@else.test"}', found) == ""
    assert markers(["shared@team.test"], [], {"shared@team.test"}) == []


def _cand(body: object, url: str = "https://app.test/api/invoices/1001") -> Candidate:
    return Candidate(_seen(url, body), "id")


def test_verdicts() -> None:
    mine = {"id": 1001, "owner": A_EMAIL, "total": "12.50"}
    raw = json.dumps(mine).encode()
    a_markers = markers([A_EMAIL], [], {B_EMAIL})
    refused = Asked(403, b'{"error": "not yours"}')
    same = Asked(200, raw)

    def run(as_b: Asked | None, nobody: Asked, *, body: object = mine, equivalent: bool = False):
        cand = _cand(body)
        again = Asked(200, cand.seen.body)
        return judge(cand, again, as_b, nobody, a_markers=a_markers, equivalent=equivalent)

    assert run(refused, refused).kind == REFUSED
    proven = run(same, refused)
    assert (proven.kind, proven.proof, proven.marker, proven.who) == (
        OTHER_ACCOUNT,
        "marker",
        "email",
        "b",
    )
    assert run(same, same).kind == NO_LOGIN
    assert run(None, refused).kind == NOT_ASKED
    # No value of A's in it: proof only when B's own version answers differently.
    prefs = {"pref_id": 1001, "layout": "grid", "digest": "weekly"}
    plain = Asked(200, json.dumps(prefs).encode())
    assert run(plain, refused, body=prefs, equivalent=True).proof == "equivalent"
    assert run(plain, refused, body=prefs).kind == SAME_FOR_ALL
    # The same for everyone, with personal data in it: worth a look, never proven.
    desk = {"agent": "help.desk@fakeshop.test", "phone": "+34 600 123 456"}
    look = run(Asked(200, json.dumps(desk).encode()), refused, body=desk)
    assert look.kind == WORTH_A_LOOK and look.personal == {"email": 1, "phone": 1}
    # Public and different per user, but nothing of A's in it: not proven either.
    public = run(plain, plain, body=prefs, equivalent=True)
    assert public.kind == WORTH_A_LOOK
    # B's own page at A's address isn't A's data, however alike the two look.
    theirs = Asked(200, json.dumps({**mine, "owner": B_EMAIL, "id": 2002}).encode())
    assert run(theirs, refused).kind == REFUSED


def test_an_unstable_answer_says_nothing() -> None:
    cand = _cand({"id": 1001, "owner": A_EMAIL, "nonce": "first-time-value"})
    again = Asked(200, json.dumps({"id": 1001, "owner": A_EMAIL, "nonce": "second"}).encode())
    out = judge(cand, again, again, again, a_markers=[], equivalent=False)
    assert out.kind == UNSTABLE


def test_equivalent_needs_bs_own_different_answer() -> None:
    cand = _cand({"pref_id": 1001, "layout": "grid", "digest": "weekly"})
    other = "https://app.test/api/invoices/2002"
    differs = _seen(other, {"pref_id": 2002, "layout": "list", "digest": "never"})
    assert has_equivalent(cand, [cand.seen], [differs])
    assert not has_equivalent(cand, [cand.seen], [_seen(other, json.loads(cand.seen.body))])
    assert not has_equivalent(cand, [cand.seen, differs], [differs])  # A fetched it too: shared
    also = _seen("https://app.test/api/invoices/3003", {"pref_id": 3003, "layout": "rows"})
    assert not has_equivalent(cand, [cand.seen, also], [differs, also])  # both browse this kind
    assert not has_equivalent(cand, [cand.seen], [_seen("https://app.test/api/x/2002", {"a": 1})])


def _visit(slot: str, cookies: list[dict[str, object]], sent_to: dict[str, dict[str, str]]):
    out = AccountVisit(Account(slot=slot, method="form"))
    out.cookies, out.sent_to = cookies, sent_to
    return out


def test_a_request_as_b_never_carries_as_credentials() -> None:
    url = "https://api.app.test/rest/v1/todos?user_id=eq.1"
    a_sent = {
        "accept": "application/json",
        "apikey": "public-anon-key",
        "authorization": "Bearer token-of-A",
        "cookie": "sid=cookie-of-A",
        "x-user-token": "per-user-secret-of-A",
        "x-tenant": "acme",
    }
    b = _visit(
        "b",
        [{"name": "sid", "value": "cookie-of-B", "domain": ".app.test", "path": "/"}],
        {"https://api.app.test": {"authorization": "Bearer token-of-B", "x-tenant": "bobs"}},
    )
    as_b = headers_as(b, url, a_sent)
    assert as_b == {
        "accept": "application/json",
        "apikey": "public-anon-key",
        "x-tenant": "bobs",  # B's own value of the app's header
        "cookie": "sid=cookie-of-B",
        "authorization": "Bearer token-of-B",
    }
    as_nobody = headers_as(None, url, a_sent)
    assert as_nobody == {"accept": "application/json", "apikey": "public-anon-key"}
    assert "of-A" not in json.dumps([as_b, as_nobody])
    seen = _seen(url, {"rows": 1}, a_sent)
    assert can_ask_as(b, seen)
    assert not can_ask_as(_visit("b", [], {}), seen)  # B has no session there: not asked as B


def test_cookie_header_follows_domain_path_and_secure() -> None:
    cookies = [
        {"name": "host", "value": "1", "domain": "app.test", "path": "/"},
        {"name": "wide", "value": "2", "domain": ".app.test", "path": "/"},
        {"name": "admin", "value": "3", "domain": "app.test", "path": "/admin"},
        {"name": "safe", "value": "4", "domain": "app.test", "path": "/", "secure": True},
        {"name": "other", "value": "5", "domain": "else.test", "path": "/"},
    ]
    assert cookie_header(cookies, "http://app.test/api/x") == "host=1; wide=2"
    assert cookie_header(cookies, "https://api.app.test/x") == "wide=2"
    assert (
        cookie_header(cookies, "https://app.test/admin/users") == "host=1; wide=2; admin=3; safe=4"
    )


def test_only_the_apps_own_hosts_are_asked_again() -> None:
    apis = {"https://api.shop-backend.example"}
    assert own_host("https://shop.example/api/orders/1", "shop.example", apis)
    assert own_host("https://api.shop.example/orders/1", "shop.example", apis)
    assert own_host("https://api.shop-backend.example/orders/1", "shop.example", apis)
    assert own_host("https://abc123.supabase.co/rest/v1/todos?id=eq.1", "shop.example", apis)
    assert not own_host("https://api.stripe.com/v1/customers/cus_1", "shop.example", apis)
    assert not own_host("https://evil-supabase.co/rest/v1/todos", "shop.example", apis)


def test_candidates_leave_out_what_the_scan_scope_excludes() -> None:
    a = _visit("a", [], {})
    a.seen = [
        _seen("https://app.test/api/orders/1001", {"id": 1001, "items": ["book", "pen"]}),
        _seen("https://app.test/admin/users/1001", {"id": 1001, "items": ["book", "pen"]}),
    ]
    kept = candidates(a, [], lambda url: "/admin/" not in url)
    assert [c.seen.url for c in kept] == ["https://app.test/api/orders/1001"]


def test_candidates_are_as_own_data_answers_only() -> None:
    a = _visit("a", [], {})
    a.seen = [
        _seen("https://app.test/api/orders/1001", {"id": 1001, "items": ["book", "pen"]}),
        _seen("https://app.test/api/orders/1001", {"id": 1001, "items": ["book", "pen"]}),
        _seen("https://app.test/api/me", {"id": 1001, "email": A_EMAIL}),
        _seen("https://app.test/api/orders/1002", {"error": "gone, nothing here"}, status=404),
        _seen("https://app.test/api/orders/1003", b"[]"),
        _seen("https://app.test/api/orders/1004/delete", {"id": 1004, "items": ["book", "pen"]}),
    ]
    assert [c.seen.url for c in candidates(a, [])] == ["https://app.test/api/orders/1001"]


def test_account_never_shows_its_secrets() -> None:
    account = Account(
        slot="a",
        method="session",
        password="pw-very-secret-1",
        cookie="sid=cookie-very-secret-2; theme=dark",
        authorization="Bearer token-very-secret-3",
    )
    assert "very-secret" not in repr(account)
    assert set(account.secrets()) == {
        "pw-very-secret-1",
        "cookie-very-secret-2",
        "Bearer token-very-secret-3",
        "token-very-secret-3",
    }
