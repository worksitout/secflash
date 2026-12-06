"""Firebase: Firestore and Storage security rules that let anyone read or write everything, read
as text through the Firebase Rules API and judged here (firebase_rules), never by asking the
database or bucket itself; and two sign-in facts from the project's Authentication config. The
saved secret is a Google service account key file: it signs a short-lived request for an access
token (the one POST, to Google's fixed token address), and everything after is GET. What the
token may do is set by the account's roles, which the card keeps to two view-only ones. Realtime
Database rules aren't in the Rules API, so they aren't read.

Uses: httpx, jwt (PyJWT), core.firebase_key, worker.jobs.cloud (base, firebase_rules, watch).
Used by: worker.jobs.cloud.
"""

import re
import time
from datetime import UTC, datetime
from functools import partial
from typing import Any

import httpx
import jwt

from core.findings import FindingIn, Severity
from core.firebase_key import KeyInvalid, ServiceAccount, parse
from worker.jobs.cloud.base import (
    TIMEOUT,
    CloudError,
    Refused,
    Skipped,
    api_client,
    finding,
    get_json,
    or_none,
)
from worker.jobs.cloud.firebase_rules import Verdict, verdict
from worker.jobs.cloud.watch import Watch, switch

GOOGLE_TOKEN = "https://oauth2.googleapis.com/token"  # noqa: S105 (an address, not a secret)
SCOPE = "https://www.googleapis.com/auth/cloud-platform"
GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"
TOKEN_SECONDS = 600
RULES = "https://firebaserules.googleapis.com/v1/"
AUTH = "https://identitytoolkit.googleapis.com/admin/v2/"
MAX_PAGES = 5
MAX_RELEASES = 20
RULESET = re.compile(r"projects/[^/?#]+/rulesets/[\w-]+")
FIRESTORE = "cloud.firestore"
STORAGE = "firebase.storage"
SIGN_IN_IDS = ("cloud.firebase.anonymous_signin", "cloud.firebase.email_enumeration")
RULES_ROLE = "the Firebase Rules Viewer role"
AUTH_ROLE = "the Firebase Authentication Viewer role, and the Identity Toolkit API switched on"
KEY_REFUSED = (
    "Google refused the key (HTTP {status}). Check that the service account still exists and "
    "its key wasn't deleted."
)


def _access_token(account: ServiceAccount) -> str:
    """A short-lived access token for the service account, from Google's token address."""
    now = int(time.time())
    claims = {
        "iss": account.client_email,
        "scope": SCOPE,
        "aud": GOOGLE_TOKEN,
        "iat": now,
        "exp": now + TOKEN_SECONDS,
    }
    try:
        assertion = jwt.encode(claims, account.private_key, algorithm="RS256")
    except Exception:  # the library's text may quote the key
        raise CloudError("The private key in the saved key file couldn't be used.") from None
    try:
        with httpx.Client(timeout=TIMEOUT, follow_redirects=False, trust_env=False) as client:
            r = client.post(GOOGLE_TOKEN, data={"grant_type": GRANT, "assertion": assertion})
    except httpx.HTTPError as exc:
        raise CloudError(f"Couldn't reach the service: {type(exc).__name__}") from exc
    if r.status_code in (400, 401, 403):
        raise Refused(KEY_REFUSED.format(status=r.status_code))
    try:
        token = r.json().get("access_token") if r.status_code == 200 else None
    except (ValueError, AttributeError):
        token = None
    if not isinstance(token, str) or not token:
        raise CloudError(f"Google's token service answered HTTP {r.status_code}.")
    return token


def _releases(client: httpx.Client, project: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    params: dict[str, Any] = {"pageSize": 100}
    for _ in range(MAX_PAGES):
        page = get_json(client, f"projects/{project}/releases", params) or {}
        out += page.get("releases") or []
        if not page.get("nextPageToken"):
            break
        params = {**params, "pageToken": page["nextPageToken"]}
    return out


def _kind(release: str) -> tuple[str, str, str]:
    """(the service, a short key for check ids, what to call it) for a release id, such as
    cloud.firestore, cloud.firestore/<database> or firebase.storage/<bucket>."""
    service, _, name = release.partition("/")
    if service == FIRESTORE:
        return (
            service,
            f"firestore.{name}" if name else "firestore",
            (f"Firestore database {name}" if name else "Firestore"),
        )
    if service == STORAGE:
        return (
            service,
            f"storage.{name}" if name else "storage",
            (f"Storage bucket {name}" if name else "Storage"),
        )
    return "", "", ""


def _source(client: httpx.Client, release: dict[str, Any]) -> str:
    """The rules text a release points at, every file of it."""
    name = str(release.get("rulesetName") or "")
    if not RULESET.fullmatch(name):
        raise CloudError("The service's answer couldn't be read.")
    files = ((get_json(client, name) or {}).get("source") or {}).get("files") or []
    return "\n".join(str(f.get("content") or "") for f in files)


def _rules_findings(key: str, label: str, service: str, seen: Verdict) -> list[FindingIn]:
    place = f"firebase:{label}"
    things = "document" if service == FIRESTORE else "file"
    if seen.open:
        can = " and ".join(word for word, on in (("read", seen.read), ("write", seen.write)) if on)
        summary = (
            f"A rule on every path lets anyone on the internet {can} every {things}, with no "
            "sign-in."
        )
        if seen.until:
            summary += (
                f" It is a test-mode rule that runs out on {seen.until.isoformat()}; after that "
                "every request is refused."
            )
        return [
            finding(
                f"cloud.firebase.rules_open.{key}",
                Severity.critical if service == FIRESTORE else Severity.medium,
                f"{label} rules let anyone {can} everything",
                place,
                summary,
                "In the Firebase console, open the Rules tab and replace the rule for every "
                "path with rules per collection or folder that check request.auth.",
            )
        ]
    if seen.ran_out:
        return [
            finding(
                f"cloud.firebase.rules_expired.{key}",
                Severity.info,
                f"{label} test rules ran out on {seen.ran_out.isoformat()}",
                place,
                "A test-mode rule that let everyone in has passed its date. It allows nothing "
                f"now, so a request that relied on it is refused, and every {things} it "
                "covered was open to anyone until then.",
                "In the Firebase console, open the Rules tab, remove the test rule and write "
                "rules that check request.auth.",
            )
        ]
    return []


def _rules(
    client: httpx.Client, skipped: Skipped, watch: Watch, project: str
) -> tuple[list[FindingIn], list[dict[str, Any]]]:
    findings: list[FindingIn] = []
    shown: list[dict[str, Any]] = []
    today = datetime.now(UTC).date()
    for release in _releases(client, project)[:MAX_RELEASES]:
        release_id = str(release.get("name") or "").partition("/releases/")[2]
        service, key, label = _kind(release_id)
        if not service:
            continue
        # A release can point at rules that were deleted: those rules are listed as not read,
        # their findings stay as they were, and the other releases are still judged.
        ids = (f"cloud.firebase.rules_open.{key}", f"cloud.firebase.rules_expired.{key}")
        source = skipped.read_item(
            f"{label} rules", RULES_ROLE, ids, partial(_source, client, release)
        )
        if source is None:
            continue
        seen = verdict(source, service, today)
        findings += _rules_findings(key, label, service, seen)
        shown.append({"name": label, "read_open": seen.read, "write_open": seen.write})
        state = "open to anyone" if seen.open else "not open to anyone"
        watch.note(f"rules.{key}", f"{label} rules", state, notable=True)
    return findings, shown


def _sign_in(config: dict[str, Any], watch: Watch) -> list[FindingIn]:
    out: list[FindingIn] = []
    sign_in = config.get("signIn") or {}
    anonymous = bool((sign_in.get("anonymous") or {}).get("enabled"))
    watch.note("auth.anonymous", "Anonymous sign-in", switch(anonymous), notable=True)
    if anonymous:
        out.append(
            finding(
                "cloud.firebase.anonymous_signin",
                Severity.info,
                "Anonymous sign-in is on",
                "firebase:Authentication",
                "Anyone can get a signed-in session without an account, so a rule that only "
                "asks for a signed-in user (request.auth != null) lets everyone in.",
                "If your app has no guest sessions, turn off Anonymous under Authentication, "
                "Sign-in method.",
            )
        )
    email = bool((sign_in.get("email") or {}).get("enabled"))
    private = (config.get("emailPrivacyConfig") or {}).get("enableImprovedEmailPrivacy") is True
    if email and not private:
        out.append(
            finding(
                "cloud.firebase.email_enumeration",
                Severity.info,
                "Email enumeration protection is off",
                "firebase:Authentication",
                "The sign-in answers tell whether an email address has an account, so someone "
                "can test a list of addresses against your app.",
                "Turn on Email enumeration protection under Authentication, Settings, User "
                "actions.",
            )
        )
    return out


def check(key: str) -> tuple[list[FindingIn], dict[str, Any]]:
    try:
        account = parse(key)
    except KeyInvalid as exc:
        raise CloudError(str(exc)) from None
    token = _access_token(account)
    skipped = Skipped()
    watch = Watch()
    with api_client(RULES, token) as client:
        findings, shown = _rules(client, skipped, watch, account.project_id)
    with api_client(AUTH, token) as client:
        read = partial(get_json, client, f"projects/{account.project_id}/config")
        config = skipped.read("Sign-in settings", AUTH_ROLE, SIGN_IN_IDS, partial(or_none, read))
    if isinstance(config, dict):
        findings += _sign_in(config, watch)
    data = {
        "project": account.project_id,
        "rules": shown,
        "skipped": skipped.as_data(),
        "watch": watch.as_data(),
        "found": [],
    }
    return findings, data
