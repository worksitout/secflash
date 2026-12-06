"""Tests for the Firebase integration: the rules reader on its own (open, test-mode, run out,
real conditions, one collection, comments and strings), then the check through fake Google APIs
shaped from their published descriptions: the signed token request, open Firestore and Storage
rules, the sign-in facts, a refused key, a missing role, a key that isn't one, and that only the
token request is a POST and no key or token is kept.

Uses: worker.jobs.cloud (firebase, firebase_rules), core.firebase_key, cryptography, jwt, respx.
Used by: pytest.
"""

import json
from datetime import date
from typing import Any
from urllib.parse import parse_qs

import httpx
import jwt
import pytest
import respx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from core.findings import Severity
from core.firebase_key import KeyInvalid, parse
from worker.jobs.cloud import firebase
from worker.jobs.cloud.base import CloudError
from worker.jobs.cloud.firebase_rules import verdict

TODAY = date(2026, 11, 16)
FS, ST = "cloud.firestore", "firebase.storage"
RULES = "https://firebaserules.googleapis.com/v1"
AUTH = "https://identitytoolkit.googleapis.com/admin/v2"
TOKEN_URL = "https://oauth2.googleapis.com/token"
ACCESS = "ya29.access-token-value"
EMAIL = "secflash@demo-shop.iam.gserviceaccount.com"

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PRIVATE = _KEY.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption(),
).decode()
KEY_FILE = json.dumps(
    {
        "type": "service_account",
        "project_id": "demo-shop",
        "client_email": EMAIL,
        "private_key": PRIVATE,
        "token_uri": "https://evil.example/token",
    }
)


def _firestore(body: str) -> str:
    return (
        "rules_version = '2';\nservice cloud.firestore {\n"
        f"  match /databases/{{database}}/documents {{\n{body}\n  }}\n}}\n"
    )


def _storage(body: str) -> str:
    return f"service firebase.storage {{\n  match /b/{{bucket}}/o {{\n{body}\n  }}\n}}\n"


EVERYTHING = "match /{document=**} { %s }"
OPEN = _firestore(EVERYTHING % "allow read, write: if true;")
TEST_MODE = _firestore(
    EVERYTHING % "allow read, write: if\n request.time < timestamp.date(2026, 12, 1);"
)
RAN_OUT = _firestore(EVERYTHING % "allow read, write: if request.time < timestamp.date(2026,3,1);")
LOCKED = _firestore(EVERYTHING % "allow read, write: if false;")
SIGNED_IN = _firestore(EVERYTHING % "allow read, write: if request.auth != null;")


# --- the rules reader ----------------------------------------------------------------------------


def test_if_true_on_every_path_is_open() -> None:
    seen = verdict(OPEN, FS, TODAY)
    assert (seen.read, seen.write, seen.until, seen.ran_out) == (True, True, None, None)


@pytest.mark.parametrize(
    "rule",
    [
        "allow read, write;",
        "allow read, write: if (true);",
        "allow read: if true; allow write: if true;",
        "allow get, list, create, update, delete: if true",
    ],
)
def test_other_spellings_of_open(rule: str) -> None:
    seen = verdict(_firestore(EVERYTHING % rule), FS, TODAY)
    assert seen.read and seen.write


def test_read_only_open_says_read_only() -> None:
    seen = verdict(
        _firestore(EVERYTHING % "allow read: if true; allow write: if false;"), FS, TODAY
    )
    assert seen.read and not seen.write


def test_test_mode_is_open_until_its_date_and_run_out_after() -> None:
    before = verdict(TEST_MODE, FS, TODAY)
    assert before.open and before.until == date(2026, 12, 1)
    on_the_day = verdict(TEST_MODE, FS, date(2026, 12, 1))
    assert not on_the_day.open and on_the_day.ran_out == date(2026, 12, 1)
    assert verdict(RAN_OUT, FS, TODAY).ran_out == date(2026, 3, 1)


@pytest.mark.parametrize(
    "source",
    [
        LOCKED,
        SIGNED_IN,
        # A public collection is a choice, not a leak.
        _firestore("match /posts/{id} { allow read: if true; }"),
        _firestore("match /posts/{id=**} { allow read: if true; }"),
        # A real condition that merely contains the word true.
        _firestore(EVERYTHING % "allow read: if resource.data.public == true;"),
        _firestore(EVERYTHING % "allow read: if true && request.auth != null;"),
        # Commented out, or inside a string.
        _firestore("// match /{document=**} { allow read, write: if true; }"),
        _firestore("/* match /{document=**} { allow read, write: if true; } */"),
        _firestore(
            "match /notes/{id} { allow read: if resource.data.t == "
            "'match /{document=**} { allow read: if true; }'; }"
        ),
        # Inside a function, not a rule.
        _firestore("function open() { return true; }\n" + EVERYTHING % "allow read: if open();"),
        "",
        "not rules at all {{{",
    ],
)
def test_what_isnt_open_to_anyone(source: str) -> None:
    seen = verdict(source, FS, TODAY)
    assert not seen.open and seen.ran_out is None


def test_one_header_for_the_whole_path_and_rules_beside_it_still_count() -> None:
    source = (
        "service cloud.firestore { match /databases/{database}/documents/{document=**} "
        "{ allow read: if true; } "
        "match /databases/{database}/documents { match /users/{id} "
        "{ allow write: if request.auth.uid == id; } } }"
    )
    seen = verdict(source, FS, TODAY)
    assert seen.read and not seen.write


def test_storage_rules_are_read_the_same_way_and_services_dont_mix() -> None:
    source = _storage("match /{allPaths=**} { allow read, write: if true; }")
    assert verdict(source, ST, TODAY).open
    assert not verdict(source, FS, TODAY).open
    assert not verdict(_storage("match /public/{f} { allow read; }"), ST, TODAY).open


# --- the key file --------------------------------------------------------------------------------


def test_the_key_file_is_parsed_and_a_wrong_one_is_refused_without_quoting_it() -> None:
    account = parse(KEY_FILE)
    assert (account.project_id, account.client_email) == ("demo-shop", EMAIL)
    for wrong in (
        "not json",
        "[]",
        json.dumps({"type": "authorized_user", "project_id": "demo-shop"}),
        json.dumps({**json.loads(KEY_FILE), "project_id": "../other/path"}),
        json.dumps({**json.loads(KEY_FILE), "private_key": ""}),
    ):
        with pytest.raises(KeyInvalid) as error:
            parse(wrong)
        assert "other/path" not in str(error.value) and "BEGIN" not in str(error.value)


# --- the check -----------------------------------------------------------------------------------


def _api(
    rules: dict[str, str],
    config: dict[str, Any] | None = None,
    config_status: int = 200,
) -> None:
    """`rules` is the rules text by release id; `config` the Authentication config."""
    respx.post(TOKEN_URL).mock(return_value=httpx.Response(200, json={"access_token": ACCESS}))
    releases = [
        {
            "name": f"projects/demo-shop/releases/{release}",
            "rulesetName": f"projects/demo-shop/rulesets/set-{n}",
        }
        for n, release in enumerate(rules)
    ]
    respx.get(f"{RULES}/projects/demo-shop/releases").mock(
        return_value=httpx.Response(200, json={"releases": releases})
    )
    for n, text in enumerate(rules.values()):
        ruleset = {"source": {"files": [{"name": "rules", "content": text}]}}
        respx.get(f"{RULES}/projects/demo-shop/rulesets/set-{n}").mock(
            return_value=httpx.Response(200, json=ruleset)
        )
    respx.get(f"{AUTH}/projects/demo-shop/config").mock(
        return_value=httpx.Response(config_status, json=config or {})
    )


@respx.mock
def test_firebase_flags_open_firestore_and_storage_rules() -> None:
    _api(
        {
            "cloud.firestore": OPEN,
            "firebase.storage/demo-shop.appspot.com": _storage(
                "match /{allPaths=**} { allow read: if true; }"
            ),
            "cloud.firestore/archive": LOCKED,
        }
    )
    findings, data = firebase.check(KEY_FILE)
    by_id = {f.check_id: f for f in findings}
    assert set(by_id) == {
        "cloud.firebase.rules_open.firestore",
        "cloud.firebase.rules_open.storage.demo-shop.appspot.com",
    }
    firestore = by_id["cloud.firebase.rules_open.firestore"]
    assert firestore.severity is Severity.critical
    assert firestore.title == "Firestore rules let anyone read and write everything"
    storage = by_id["cloud.firebase.rules_open.storage.demo-shop.appspot.com"]
    assert storage.severity is Severity.medium and "read everything" in storage.title
    assert data["project"] == "demo-shop"
    assert data["rules"][2] == {
        "name": "Firestore database archive",
        "read_open": False,
        "write_open": False,
    }


@respx.mock
def test_firebase_says_when_test_rules_are_still_open_or_have_run_out() -> None:
    far = _firestore(EVERYTHING % "allow read, write: if request.time < timestamp.date(2999,1,1);")
    _api({"cloud.firestore": far, "cloud.firestore/old": RAN_OUT})
    findings, _ = firebase.check(KEY_FILE)
    by_id = {f.check_id: f for f in findings}
    assert "2999-01-01" in by_id["cloud.firebase.rules_open.firestore"].summary
    ran_out = by_id["cloud.firebase.rules_expired.firestore.old"]
    assert ran_out.severity is Severity.info and "2026-03-01" in ran_out.title


@respx.mock
def test_firebase_reports_sign_in_facts_as_info() -> None:
    _api(
        {"cloud.firestore": LOCKED},
        {"signIn": {"anonymous": {"enabled": True}, "email": {"enabled": True}}},
    )
    findings, _ = firebase.check(KEY_FILE)
    assert {f.check_id: f.severity for f in findings} == {
        "cloud.firebase.anonymous_signin": Severity.info,
        "cloud.firebase.email_enumeration": Severity.info,
    }


@respx.mock
def test_firebase_is_quiet_on_locked_rules_and_careful_sign_in_settings() -> None:
    _api(
        {"cloud.firestore": SIGNED_IN},
        {
            "signIn": {"anonymous": {"enabled": False}, "email": {"enabled": True}},
            "emailPrivacyConfig": {"enableImprovedEmailPrivacy": True},
        },
    )
    findings, data = firebase.check(KEY_FILE)
    assert findings == [] and data["skipped"] == []


@respx.mock
def test_a_project_without_authentication_has_no_sign_in_findings() -> None:
    _api({"cloud.firestore": LOCKED}, config_status=404)
    findings, data = firebase.check(KEY_FILE)
    assert findings == [] and data["skipped"] == []


@respx.mock
def test_a_missing_role_lists_the_part_and_the_rules_are_still_judged() -> None:
    _api({"cloud.firestore": OPEN}, config_status=403)
    findings, data = firebase.check(KEY_FILE)
    assert [f.check_id for f in findings] == ["cloud.firebase.rules_open.firestore"]
    assert data["skipped"] == [
        {
            "check": "Sign-in settings",
            "needs": firebase.AUTH_ROLE,
            "ids": ["cloud.firebase.anonymous_signin", "cloud.firebase.email_enumeration"],
        }
    ]
    assert "Firebase Authentication Viewer" in firebase.AUTH_ROLE


@respx.mock
def test_the_token_request_is_signed_for_googles_address_and_nothing_else_is_a_post() -> None:
    _api({"cloud.firestore": OPEN})
    findings, data = firebase.check(KEY_FILE)
    posts = [call.request for call in respx.calls if call.request.method != "GET"]
    assert [str(request.url) for request in posts] == [TOKEN_URL]  # never the file's token_uri
    form = parse_qs(posts[0].content.decode())
    assert form["grant_type"] == ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
    claims = jwt.decode(
        form["assertion"][0], _KEY.public_key(), algorithms=["RS256"], audience=TOKEN_URL
    )
    assert claims["iss"] == EMAIL and claims["exp"] - claims["iat"] == firebase.TOKEN_SECONDS
    assert "authorization" not in posts[0].headers
    reads = [call.request for call in respx.calls if call.request.method == "GET"]
    assert all(request.headers["authorization"] == f"Bearer {ACCESS}" for request in reads)
    kept = str(data) + str([f.model_dump() for f in findings])
    assert ACCESS not in kept and "PRIVATE KEY" not in kept and EMAIL not in kept


@respx.mock
def test_firebase_says_when_google_refuses_the_key_or_the_role_is_missing() -> None:
    respx.post(TOKEN_URL).mock(return_value=httpx.Response(400, json={"error": "invalid_grant"}))
    with pytest.raises(CloudError, match="refused the key"):
        firebase.check(KEY_FILE)
    _api({})
    respx.get(f"{RULES}/projects/demo-shop/releases").mock(return_value=httpx.Response(403))
    with pytest.raises(CloudError, match="permissions"):
        firebase.check(KEY_FILE)


def test_a_saved_value_that_isnt_a_key_file_never_reaches_google() -> None:
    with respx.mock(assert_all_called=False) as router:
        with pytest.raises(CloudError, match="service account key"):
            firebase.check("AIzaSy-not-a-key-file")
        broken = json.dumps({**json.loads(KEY_FILE), "private_key": "not a pem"})
        with pytest.raises(CloudError, match="private key"):
            firebase.check(broken)
        assert not router.calls


@respx.mock
def test_rules_that_are_gone_are_listed_and_the_other_rules_are_still_judged() -> None:
    _api({"cloud.firestore": OPEN, "cloud.firestore/archive": OPEN})
    respx.get(f"{RULES}/projects/demo-shop/rulesets/set-0").mock(
        return_value=httpx.Response(404, json={})
    )
    findings, data = firebase.check(KEY_FILE)
    assert [f.check_id for f in findings] == ["cloud.firebase.rules_open.firestore.archive"]
    assert [r["name"] for r in data["rules"]] == ["Firestore database archive"]
    # Not read, with no permission named; the findings of those rules are kept as they were.
    ids = ["cloud.firebase.rules_open.firestore", "cloud.firebase.rules_expired.firestore"]
    assert data["skipped"] == [{"check": "Firestore rules", "needs": "", "ids": ids}]
    assert "rules.firestore" not in data["watch"] and "rules.firestore.archive" in data["watch"]


@respx.mock
def test_the_releases_list_missing_still_fails_the_check() -> None:
    _api({"cloud.firestore": OPEN})
    respx.get(f"{RULES}/projects/demo-shop/releases").mock(
        return_value=httpx.Response(404, json={})
    )
    with pytest.raises(CloudError, match="HTTP 404"):
        firebase.check(KEY_FILE)
