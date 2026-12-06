"""DKIM lookup: Hostinger and Resend selectors are tried, the mail provider named by MX or SPF adds
its selectors, and a miss says which selectors were tried.

Uses: worker.jobs.email_dns. Used by: pytest.
"""

from worker.jobs.email_dns import analyse, likely_selectors


def fake(table: dict[tuple[str, str], list[str]]):  # type: ignore[no-untyped-def]
    return lambda name, rtype: table.get((name, rtype), [])


def test_hostinger_and_resend_selectors_are_found() -> None:
    t = {
        ("example.com", "MX"): ["mx1.hostinger.com"],
        ("hostingermail-a._domainkey.example.com", "TXT"): ["v=DKIM1; p=abc"],
        ("resend._domainkey.example.com", "TXT"): ["v=DKIM1; p=def"],
    }
    _, data = analyse("example.com", fake(t), [])
    assert data["dkim_selectors_found"] == ["hostingermail-a", "resend"]


def test_provider_picks_its_selectors() -> None:
    assert likely_selectors(["mx.example.mail.protection.outlook.com"], []) == [
        "selector1",
        "selector2",
    ]
    assert "s1" in likely_selectors([], ["v=spf1 include:sendgrid.net ~all"])
    assert likely_selectors(["mx.unknown.test"], ["v=spf1 -all"]) == []


def test_a_miss_lists_what_was_tried_and_does_not_claim_there_is_no_dkim() -> None:
    out, data = analyse(
        "example.com",
        fake({("example.com", "MX"): ["aspmx.l.google.com"]}),
        ["mine"],
    )
    (f,) = [f for f in out if f.check_id == "email.dkim_not_found"]
    assert f.title == "No DKIM key found at the selectors we tried"
    assert f.severity == "info"
    tried = f.evidence["tried"]  # type: ignore[index]
    assert tried[0] == "mine" and "google" in tried and "hostingermail-c" in tried
    assert all(s in (f.summary or "") for s in tried)
    assert data["dkim_selectors_tried"] == tried
