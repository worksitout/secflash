"""Tests for the DOM key scan: keys in comments, attributes, <head> tags and runtime state, JWT
payload decoding (Supabase service_role critical, anon public by design, expiry), the widened key
names (digits kept, placeholders ignored, personal data counted), and the JS check's JWT verdict.
Fake keys are built at run time so no key-shaped string sits in the repo.

Uses: worker.jobs.re_exposure.leaks, .dom, .state, worker.jobs.security.tokens,
worker.jobs.js_checks. Used by: pytest.
"""

import base64
import json
import random
import string

from worker.jobs.js_checks import key_finding
from worker.jobs.re_exposure.dom import summarize
from worker.jobs.re_exposure.dom_findings import findings, public_keys_finding
from worker.jobs.re_exposure.leaks import scan
from worker.jobs.re_exposure.state import scan_value
from worker.jobs.security.gitleaks import scan_text
from worker.jobs.security.tokens import jwt_verdict

PAGE = "https://shop.test/"
NOW = 1_800_000_000
RNG = random.Random(7)


def rand(n: int) -> str:
    return "".join(RNG.choice(string.ascii_letters + string.digits) for _ in range(n))


def jwt(payload: dict[str, object], alg: str = "HS256", sig: str = "c2lnbmF0dXJlLXZhbHVl") -> str:
    def b64(d: dict[str, object]) -> str:
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")

    return f"{b64({'alg': alg, 'typ': 'JWT'})}.{b64(payload)}.{sig}"


SUPABASE = {"iss": "supabase", "ref": "abcd", "iat": NOW, "exp": NOW + 9}
SERVICE = jwt({**SUPABASE, "role": "service_role"})
ANON = jwt({**SUPABASE, "role": "anon"})
STRIPE_LIVE = "sk_" + "live_" + rand(32)
OPENAI = "sk-" + "proj-" + rand(48)


def test_jwt_verdicts() -> None:
    assert jwt_verdict(SERVICE, NOW)["kind"] == "supabase_service_role"
    assert jwt_verdict(SERVICE, NOW)["tier"] == "high"
    anon = jwt_verdict(ANON, NOW)
    assert anon["public"] and anon["kind"] == "supabase_anon"
    admin = jwt_verdict(jwt({"sub": "1", "roles": ["user", "admin"], "exp": NOW + 60}), NOW)
    assert admin["kind"] == "admin_token" and admin["tier"] == "high"
    hasura = {"https://hasura.io/jwt/claims": {"x-hasura-default-role": "admin"}, "exp": NOW + 9}
    assert jwt_verdict(jwt(hasura), NOW)["kind"] == "admin_token"
    plain = {"sub": "1", "iat": NOW, "exp": NOW + 60}
    assert jwt_verdict(jwt(plain), NOW)["tier"] == "medium"
    assert jwt_verdict(jwt({"sub": "1"}), NOW)["tier"] == "high"  # never expires: one step up
    assert jwt_verdict(jwt({**plain, "exp": NOW - 5}), NOW)["tier"] == "suspicious"  # expired
    assert jwt_verdict(jwt(plain, alg="none", sig=""), NOW)["kind"] == "unsigned"
    fb = {"iss": "https://securetoken.google.com/shop", "exp": NOW + 60}
    assert jwt_verdict(jwt(fb), NOW)["kind"] == "firebase_id_token"
    assert jwt_verdict("eyJx.eyJy.z") is None


def test_keys_in_comments_attributes_and_head_are_found_and_masked() -> None:
    html = (
        f"<!-- stripe: {STRIPE_LIVE} -->"
        f'<div data-config="openai={OPENAI}"></div>'
        f'<div data-sb="{SERVICE}"></div>'
        '<meta name="supabase-key" content="' + ANON + '">'
        '<input type="hidden" name="smtp_password" value="Hunter2Secret!">'
        '<input type="hidden" name="api_key" value="your_api_key">'  # a placeholder
    )
    s = summarize(html, {}, "shop.test")
    dumped = json.dumps(s)
    for value in (STRIPE_LIVE, OPENAI, SERVICE, ANON, "Hunter2Secret"):
        assert value not in dumped
    keys = {k["where"]: k for k in s["keys"]}
    assert keys["HTML comment"]["tier"] == "high"
    assert keys["div data-config"]["rule"] == "openai-anthropic-in-dom"
    assert keys["input smtp_password"]["rule"] == "password-in-hidden-input"
    assert "input api_key" not in keys
    assert s["tokens"][0]["kind"] == "supabase_service_role"
    assert [p["label"] for p in s["public_keys"]] == ["Supabase anon key"]
    ids = {f.check_id: f for f in findings(PAGE, s)}
    assert ids["re.dom_secret_key"].severity == "critical"
    assert ids["re.dom_tokens"].severity == "critical"
    assert "service_role" in ids["re.dom_tokens"].title
    pub = public_keys_finding(PAGE, s["public_keys"])
    assert pub.severity == "info" and pub.check_id == "re.dom_public_keys"


def test_runtime_state_is_scanned_for_keys_but_html_scripts_are_left_to_js_checks() -> None:
    blob = json.dumps({"cfg": {"openaiKey": OPENAI}})
    s = summarize("", {"globals": {"__APP_STATE__": blob}}, "shop.test")
    assert s["state"][0]["keys"][0]["rule"] == "openai-anthropic-in-dom"
    html = f'<script id="__NEXT_DATA__" type="application/json">{blob}</script>'
    inline = summarize(html, {}, "shop.test")["state"][0]
    assert inline["secret_fields"] == ["openaiKey"] and "keys" not in inline  # js_checks has it


def test_key_names_personal_data_and_internal_hosts() -> None:
    hit = scan_value({"user": {"2faSecret": "JBSWY3DPEHPK3PXP"}})
    assert hit is not None and hit["secret_fields"] == ["2faSecret"]  # digits are kept
    assert scan_value({"siteKey": "6LcXXXXXXXXXXXXXXXXXXXXXX"}) is None
    people = {"rows": [{"phone": "+385 91 111"}, {"phone": "+385 91 222"}]}
    assert scan_value(people)["personal_data"] == {"phone": 2}
    assert scan_value({"shop": {"phone": "+385 1 234"}}) is None  # the shop's own
    assert scan_value({"u": {"dob": "1990-01-01"}})["personal_data"] == {"dob": 1}
    infra = {"config": {"backendUrl": "http://10.0.3.7:9000"}}
    assert scan_value(infra, "shop.test")["internal_fields"] == ["backendUrl"]
    assert scan_value({"x": {"signingToken": rand(40)}})["secret_fields"] == ["signingToken"]
    assert scan_value({"x": {"tokenId": rand(40)}}) is None


def test_public_and_suspicious_hits_are_not_secret_keys() -> None:
    hits = scan(f"pk_live_{rand(30)}\nAC{'a1' * 16}", "comment", ["a", "b"])
    assert {h["tier"] for h in hits} <= {"suspicious", "medium"}
    s = summarize(f"<!-- pk_live_{rand(30)} -->", {}, "shop.test")
    assert s["keys"] == [] and s["public_keys"]


def test_js_checks_judges_jwts_by_payload() -> None:
    js = f'const a="{ANON}";const b="{SERVICE}";'
    hits = {h["jwt"]["kind"]: h for h in scan_text(js) if h["rule"] == "jwt"}
    anon = key_finding("https://shop.test/app.js", hits["supabase_anon"])
    assert anon.severity == "info" and anon.check_id == "keys.supabase-anon"
    service = key_finding("https://shop.test/app.js", hits["supabase_service_role"])
    assert service.check_id == "keys.jwt.supabase_service_role"
