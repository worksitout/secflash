"""Tests for the email domain checks with a fake DNS table.

Uses: worker.jobs.email_dns. Used by: pytest.
"""

from worker.jobs.email_dns import analyse, count_spf_lookups, mail_domain


def fake(table: dict[tuple[str, str], list[str]]):
    return lambda name, rtype: table.get((name, rtype), [])


def ids(out) -> set[str]:
    return {f.check_id for f in out}


def test_bare_domain_can_be_spoofed() -> None:
    out, data = analyse("example.com", fake({("example.com", "MX"): ["mx.example.com"]}), [])
    assert {
        "email.spf_missing",
        "email.dmarc_missing",
        "email.dkim_not_found",
        "email.mta_sts_missing",
    } <= ids(out)
    assert data["verdict"] == "can"


def test_well_set_up_domain() -> None:
    t = {
        ("example.com", "MX"): ["aspmx.l.google.com"],
        ("example.com", "TXT"): [
            "v=spf1 include:_spf.google.com -all",
            "google-app-verification=x",
        ],
        ("_spf.google.com", "TXT"): ["v=spf1 include:_netblocks.google.com ~all"],
        ("google._domainkey.example.com", "TXT"): ["v=DKIM1; k=rsa; p=MIIB"],
        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@example.com"],
        ("_mta-sts.example.com", "TXT"): ["v=STSv1; id=1"],
    }
    out, data = analyse("example.com", fake(t), [])
    assert out == []
    assert data["verdict"] == "cannot" and data["dkim_selectors_found"] == ["google"]


def test_dmarc_none_and_plus_all() -> None:
    t = {
        ("example.com", "TXT"): ["v=spf1 +all"],
        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=none"],
    }
    out, data = analyse("example.com", fake(t), [])
    assert {"email.spf_pass_all", "email.dmarc_none", "email.dmarc_no_rua"} <= ids(out)
    assert data["verdict"] == "can"


def test_spf_lookup_count() -> None:
    t = {
        ("a.example", "TXT"): ["v=spf1 include:b.example mx a ~all"],
        ("b.example", "TXT"): ["v=spf1 ip4:1.2.3.4 include:c.example ~all"],
        ("c.example", "TXT"): ["v=spf1 a:x.example ~all"],
    }
    assert count_spf_lookups("v=spf1 include:a.example ~all", fake(t)) == 6


def test_custom_selector_and_mail_domain() -> None:
    t = {
        ("custom._domainkey.example.com", "TXT"): ["v=DKIM1; p=abc"],
        ("example.com", "MX"): ["mx"],
    }
    _, data = analyse("example.com", fake(t), ["custom"])
    assert data["dkim_selectors_found"] == ["custom"]
    assert mail_domain("WWW.Example.com.") == "example.com"
