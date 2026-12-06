"""Tests for DOM exposure: page data with secrets or other people's emails, hidden fields the
server might trust, tokens in the HTML, comments, hidden admin links and generator versions. The
normal things (a CSRF token, React markers, a plain __NEXT_DATA__) must stay quiet, and no value
from the page may end up in the summary.

Uses: worker.jobs.re_exposure.dom, tests.site.server (the bad and good DOM). Used by: pytest.
"""

import json

from tests.site.dom import DOM_BAD, DOM_GOOD
from worker.jobs.re_exposure.dom import summarize
from worker.jobs.re_exposure.dom_findings import findings
from worker.jobs.re_exposure.state import scan_value

PAGE = "https://shop.test/"


def test_bad_dom_is_reported_without_values() -> None:
    hidden = {"hidden": [{"target": "/admin/dashboard", "word": "admin"}]}
    s = summarize(DOM_BAD, hidden, "shop.test")
    dumped = json.dumps(s)
    for value in ("ann@fakeshop.test", "sk_test_fake", "19.99", "4711", "eyJhbGci"):
        assert value not in dumped  # rule 18: names and counts only
    ids = {f.check_id: f for f in findings(PAGE, s)}
    assert set(ids) == {
        "re.dom_state_data",
        "re.dom_tokens",
        "re.dom_client_values",
        "re.html_comments",
        "re.dom_hidden_admin",
        "re.generator_version",
        "re.dom_secret_key",
        "re.head_leaks",
    }
    state = ids["re.dom_state_data"]
    assert state.severity == "critical" and "2 email addresses" in state.title
    assert ids["re.html_comments"].severity == "critical"  # a login in a comment
    assert ids["re.html_comments"].evidence["hosts"] == ["10.0.4.2"]
    kinds = {f["kind"] for f in ids["re.dom_client_values"].evidence["fields"]}
    assert kinds == {"price", "user id"}  # the CSRF token isn't one
    assert "WordPress 6.4.2" in ids["re.generator_version"].title


def test_good_dom_is_silent() -> None:
    hidden = {"hidden": [{"target": "/about", "word": ""}]}
    assert findings(PAGE, summarize(DOM_GOOD, hidden, "shop.test")) == []


def test_state_on_window_is_read() -> None:
    html = (
        "<script>window.__INITIAL_STATE__ = "
        '{"user":{"isAdmin":true,"accessToken":"a8f3k2m9q1"}};</script>'
    )
    s = summarize(html, {}, "shop.test")
    assert s["state"][0]["name"] == "__INITIAL_STATE__"
    assert s["state"][0]["secret_fields"] == ["accessToken"]
    globals_ = {"globals": {"__APOLLO_STATE__": json.dumps({"User:1": {"email": "a@b.co"}})}}
    assert summarize("", globals_, "shop.test")["state"] == []  # one email is the page's own


def test_scan_value_ignores_empty_and_public_fields() -> None:
    assert scan_value({"password": "", "role": None, "title": "x"}) is None
    assert scan_value({"blocks": [{"role": "button"}, {"role": "user"}]}) is None
    assert scan_value({"me": {"roles": ["viewer", "admin"]}})["role_fields"] == ["roles"]
    not_json = '<script id="__NEXT_DATA__" type="application/json">not json</script>'
    assert summarize(not_json, {}, "shop.test")["state"] == []
    assert scan_value({"users": [{"email": "a@b.co"}, {"email": "c@d.co"}]}) == {
        "sensitive": True,
        "secret_fields": [],
        "role_fields": [],
        "emails": 2,
        "tokens": 0,
    }


def test_comment_and_head_patterns() -> None:
    s = summarize(DOM_BAD, {}, "shop.test", "https://shop.test/")
    found = {p["id"]: p for p in s["comments"]["patterns"]}
    assert found["comment.credential_pair"]["example"] == ""  # a login is never echoed back
    assert found["comment.private_ip"]["example"] == "10.0.4.2"
    assert [h["example"] for h in s["head"]] == ["staging.fakeshop.test"]  # not the Firebase host
    assert "Demo1234" not in json.dumps(s)


def test_a_note_with_a_secret_is_counted_not_quoted() -> None:
    s = summarize("<!-- TODO rotate: password=Winter2026! -->", {}, "shop.test")
    assert s["comments"]["notes"] == 1 and s["comments"]["examples"] == []
