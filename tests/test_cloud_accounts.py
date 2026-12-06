"""Tests for the account checks through fake APIs: Cloudflare (members without 2FA, old or unused
API tokens), Supabase (members without MFA, email confirmation off, short passwords, no
leaked-password check, no captcha) and Vercel (a leaked token, a domain running out or not
verified, the firewall off, a weak team default). Also that no email address, name or secret from
an answer is ever kept, that a part the token can't read is named while the rest runs, and that
only GET is sent.

Uses: worker.jobs.cloud (cloudflare, supabase, vercel), respx, tests.test_cloud_providers.
Used by: pytest.
"""

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import respx

from core.codes import resolve
from core.findings import Severity
from tests.test_cloud_providers import (
    CF,
    GOOD,
    SB,
    SB_AUTH,
    TOKEN,
    VC,
    _cf_api,
    _ids,
    _sb_settings,
    _vc_api,
)
from worker.jobs.cloud import cloudflare, supabase, vercel

EMAIL = "ada@example.com"
PROJECT = {"id": "p1", "name": "site", "ssoProtection": {"deploymentType": "preview"}}


def _ago(days: int) -> str:
    return (datetime.now(UTC) - timedelta(days=days)).isoformat()


def _kept(findings: list[Any], data: dict[str, Any]) -> str:
    """Everything a check hands on to be stored."""
    return str([f.model_dump(mode="json") for f in findings]) + str(data)


def _cloudflare(members: list[dict[str, Any]], tokens: list[dict[str, Any]]) -> None:
    _cf_api(GOOD, [])
    account = f"{CF}/accounts/acc1"
    respx.get(f"{CF}/accounts").mock(
        return_value=httpx.Response(200, json={"result": [{"id": "acc1", "name": f"{EMAIL}'s"}]})
    )
    for unused in ("r2/buckets", "pages/projects"):
        respx.get(f"{account}/{unused}").mock(return_value=httpx.Response(404, json={}))
    for path, items in (("members", members), ("tokens", tokens)):
        respx.get(f"{account}/{path}").mock(
            return_value=httpx.Response(
                200, json={"result": items, "result_info": {"total_pages": 1}}
            )
        )


def _member(id_: str, two_factor: bool, status: str = "accepted") -> dict[str, Any]:
    user = {"id": f"u-{id_}", "email": EMAIL, "two_factor_authentication_enabled": two_factor}
    return {"id": id_, "status": status, "email": EMAIL, "user": user}


@respx.mock
def test_cloudflare_counts_members_without_2fa_and_keeps_no_email() -> None:
    members = [_member("m1", False), _member("m2", True), _member("m3", False, "pending")]
    _cloudflare(members, [])
    findings, data = cloudflare.check(TOKEN)
    f = _ids(findings)["cloud.cloudflare.member_no_2fa.acc1"]
    assert f.severity == Severity.medium and f.title.startswith("1 member logs in")
    assert f.evidence == {"count": 1, "member_ids": ["m1"]}
    assert EMAIL not in _kept(findings, data)


@respx.mock
def test_cloudflare_notes_old_and_unused_tokens_by_id_only() -> None:
    tokens = [
        {"id": "t1", "name": EMAIL, "status": "active", "issued_on": _ago(200)},  # never used
        {"id": "t2", "status": "active", "issued_on": _ago(400), "last_used_on": _ago(1)},
        {"id": "t3", "status": "active", "issued_on": _ago(400), "last_used_on": _ago(120)},
        {
            "id": "t4",
            "status": "active",
            "issued_on": _ago(400),
            "last_used_on": _ago(1),
            "expires_on": (datetime.now(UTC) + timedelta(days=30)).isoformat(),
        },
        {"id": "t5", "status": "disabled", "issued_on": _ago(900)},
        {"id": "t6", "status": "active", "issued_on": _ago(5)},
    ]
    _cloudflare([], tokens)
    findings, data = cloudflare.check(TOKEN)
    f = _ids(findings)["cloud.cloudflare.stale_tokens.acc1"]
    assert f.severity == Severity.info and f.title == "3 API tokens are old or unused"
    assert f.evidence == {"unused": 2, "old": 1, "token_ids": ["t1", "t2", "t3"]}
    assert EMAIL not in _kept(findings, data)


@respx.mock
def test_a_cloudflare_token_without_account_permissions_names_them() -> None:
    _cloudflare([], [])
    for path in ("members", "tokens"):
        respx.get(f"{CF}/accounts/acc1/{path}").mock(return_value=httpx.Response(403, json={}))
    findings, data = cloudflare.check(TOKEN)
    assert findings == []
    assert [(p["check"], p["needs"]) for p in data["skipped"]] == [
        ("Members without 2FA", "Account Settings: Read"),
        ("API tokens", "Account API Tokens: Read"),
    ]
    assert {call.request.method for call in respx.calls} == {"GET"}


def _supabase(lints: list[dict[str, Any]] | None = None, **answers: Any) -> tuple[Any, Any]:
    _sb_settings(**answers)
    project = {"id": "abc", "name": "shop", "organization_id": "org1"}
    respx.get(f"{SB}/projects").mock(return_value=httpx.Response(200, json=[project]))
    respx.get(f"{SB}/projects/abc/advisors/security").mock(
        return_value=httpx.Response(200, json={"lints": lints or []})
    )
    respx.get(f"{SB}/projects/abc/database/backups").mock(
        return_value=httpx.Response(200, json={"pitr_enabled": True, "backups": []})
    )
    if "members" in answers:
        respx.get(f"{SB}/organizations/org1/members").mock(
            return_value=httpx.Response(200, json=answers["members"])
        )
    return supabase.check(TOKEN)


def _person(id_: str, mfa: bool) -> dict[str, Any]:
    return {"user_id": id_, "user_name": "ada", "email": EMAIL, "mfa_enabled": mfa}


@respx.mock
def test_supabase_counts_members_without_mfa_and_keeps_no_email() -> None:
    findings, data = _supabase(members=[_person("u1", False), _person("u2", True)])
    f = _ids(findings)["cloud.supabase.member_no_mfa.org1"]
    assert f.severity == Severity.medium and f.evidence == {"count": 1, "member_ids": ["u1"]}
    assert f.location == "supabase:organization org1"
    assert EMAIL not in _kept(findings, data) and "ada" not in _kept(findings, data)


@respx.mock
def test_supabase_is_quiet_when_logins_are_set_up_well() -> None:
    findings, _ = _supabase(members=[_person("u1", True)])
    assert findings == []


@respx.mock
def test_supabase_flags_login_settings_and_never_keeps_a_secret() -> None:
    weak = {
        "mailer_autoconfirm": True,
        "external_email_enabled": True,
        "disable_signup": False,
        "password_min_length": 6,
        "password_hibp_enabled": False,
        "security_captcha_enabled": False,
        "smtp_pass": "smtp-secret-value",
        "external_google_secret": "google-secret-value",
    }
    findings, data = _supabase(members=[], auth=weak)
    found = _ids(findings)
    assert found["cloud.supabase.email_unconfirmed.abc"].severity == Severity.medium
    assert found["cloud.supabase.weak_passwords.abc"].severity == Severity.info
    assert "6 characters" in found["cloud.supabase.weak_passwords.abc"].title
    assert found["cloud.supabase.no_leaked_password_check.abc"].severity == Severity.info
    assert found["cloud.supabase.no_captcha.abc"].severity == Severity.info
    assert len(found) == 4 and "secret-value" not in _kept(findings, data)


@respx.mock
def test_supabase_skips_email_confirmation_when_nobody_can_sign_up() -> None:
    closed = {**SB_AUTH, "mailer_autoconfirm": True, "disable_signup": True}
    assert _supabase(members=[], auth=closed)[0] == []


@respx.mock
def test_supabase_leaves_the_leaked_password_check_to_its_own_advisor() -> None:
    lint = {"name": "auth_leaked_password_protection", "level": "WARN", "cache_key": "k"}
    findings, _ = _supabase([lint], members=[], auth={**SB_AUTH, "password_hibp_enabled": False})
    assert list(_ids(findings)) == ["cloud.supabase.auth_leaked_password_protection.k"]


@respx.mock
def test_a_supabase_token_without_the_account_permissions_names_them() -> None:
    _sb_settings()
    respx.get(f"{SB}/projects/abc/config/auth").mock(return_value=httpx.Response(403, json={}))
    respx.get(f"{SB}/organizations/org1/members").mock(return_value=httpx.Response(403, json={}))
    project = {"id": "abc", "name": "shop", "organization_id": "org1"}
    respx.get(f"{SB}/projects").mock(return_value=httpx.Response(200, json=[project]))
    respx.get(f"{SB}/projects/abc/advisors/security").mock(
        return_value=httpx.Response(200, json={"lints": []})
    )
    respx.get(f"{SB}/projects/abc/database/backups").mock(
        return_value=httpx.Response(200, json={"pitr_enabled": True, "backups": []})
    )
    findings, data = supabase.check(TOKEN)
    assert findings == []
    assert [(p["check"], p["needs"]) for p in data["skipped"]] == [
        ("Login settings", "Auth Config: Read"),
        ("Members without MFA", "Organization Members: Read"),
    ]


def _ms(days: int) -> int:
    return int((datetime.now(UTC) + timedelta(days=days, hours=1)).timestamp() * 1000)


@respx.mock
def test_vercel_is_quiet_when_nothing_is_wrong() -> None:
    _vc_api([PROJECT])
    findings, data = vercel.check(TOKEN, "team1")
    assert findings == [] and data["skipped"] == []


@respx.mock
def test_vercel_flags_a_token_marked_as_leaked_by_its_id() -> None:
    tokens = [
        {"id": "tok1", "name": EMAIL, "leakedAt": 1730000000000, "leakedUrl": "https://x.example"},
        {"id": "tok2", "name": "ci", "leakedAt": None},
    ]
    _vc_api([PROJECT], tokens=tokens)
    findings, data = vercel.check(TOKEN)
    f = _ids(findings)["cloud.vercel.token_leaked.tok1"]
    assert f.severity == Severity.medium and f.evidence == {"token_id": "tok1"}
    assert len(findings) == 1
    assert EMAIL not in _kept(findings, data) and "x.example" not in _kept(findings, data)


@respx.mock
def test_vercel_flags_domains_running_out_or_not_verified() -> None:
    domains = [
        {"name": "soon.example", "expiresAt": _ms(10), "verified": True},
        {"name": "gone.example", "expiresAt": _ms(-3), "verified": True},
        {"name": "fine.example", "expiresAt": _ms(200), "verified": True},
        {"name": "elsewhere.example", "expiresAt": None, "verified": False},
    ]
    _vc_api([PROJECT], domains=domains)
    found = _ids(vercel.check(TOKEN)[0])
    assert set(found) == {
        "cloud.vercel.domain_expiring.soon.example",
        "cloud.vercel.domain_expiring.gone.example",
        "cloud.vercel.domain_unverified.elsewhere.example",
    }
    assert "runs out in 10 days" in found["cloud.vercel.domain_expiring.soon.example"].title
    assert "has run out" in found["cloud.vercel.domain_expiring.gone.example"].title


@respx.mock
def test_vercel_flags_the_firewall_off_and_says_nothing_without_a_setup() -> None:
    _vc_api([PROJECT], firewall={"firewallEnabled": False})
    found = _ids(vercel.check(TOKEN)[0])
    assert found["cloud.vercel.firewall_off.site"].severity == Severity.medium
    respx.get(f"{VC}/v1/security/firewall/config/active").mock(
        return_value=httpx.Response(404, json={})
    )
    findings, data = vercel.check(TOKEN)
    assert findings == [] and data["skipped"] == []


@respx.mock
def test_vercel_notes_a_team_whose_new_projects_start_unprotected() -> None:
    _vc_api([PROJECT], team={"id": "team1", "defaultDeploymentProtection": {}})
    found = _ids(vercel.check(TOKEN, "team1")[0])
    assert found["cloud.vercel.team_default_protection.team1"].severity == Severity.info
    protected = {"defaultDeploymentProtection": {"ssoProtection": {"deploymentType": "preview"}}}
    _vc_api([PROJECT], team=protected)
    assert vercel.check(TOKEN, "team1")[0] == []


@respx.mock
def test_a_vercel_token_that_cant_read_its_own_tokens_still_checks_the_rest() -> None:
    _vc_api([PROJECT], firewall={"firewallEnabled": False})
    respx.get(f"{VC}/v5/user/tokens").mock(return_value=httpx.Response(403, json={}))
    findings, data = vercel.check(TOKEN)
    assert list(_ids(findings)) == ["cloud.vercel.firewall_off.site"]
    assert [p["check"] for p in data["skipped"]] == ["Leaked tokens"]
    assert {call.request.method for call in respx.calls} == {"GET"}
    assert not any("env" in call.request.url.path for call in respx.calls)


def test_each_account_check_has_its_own_code() -> None:
    codes = {
        "cloud.cloudflare.member_no_2fa.acc1": "SF-CLD-313",
        "cloud.cloudflare.stale_tokens.acc1": "SF-CLD-314",
        "cloud.vercel.token_leaked.tok1": "SF-CLD-404",
        "cloud.vercel.domain_expiring.soon.example": "SF-CLD-405",
        "cloud.vercel.domain_unverified.x.example": "SF-CLD-406",
        "cloud.vercel.firewall_off.site": "SF-CLD-407",
        "cloud.vercel.team_default_protection.team1": "SF-CLD-408",
        "cloud.supabase.member_no_mfa.org1": "SF-CLD-529",
        "cloud.supabase.email_unconfirmed.abc": "SF-CLD-530",
        "cloud.supabase.weak_passwords.abc": "SF-CLD-531",
        "cloud.supabase.no_leaked_password_check.abc": "SF-CLD-532",
        "cloud.supabase.no_captcha.abc": "SF-CLD-533",
    }
    for check_id, code in codes.items():
        assert resolve(check_id, "security").code == code
