"""Turns the cross-account verdicts into findings. Proven ones state what happened; the ones
without proof say "it looks like" and carry possible=True (the dashboard's "Possible" label).
Evidence holds statuses, sizes, fingerprints and kinds of personal data with counts: never a
body, a header or a value.
Uses: core.findings, worker.jobs.access (body, guard, personal, verdict).
Used by: worker.jobs.access.run.
"""

from typing import Any
from urllib.parse import urlsplit

from core.findings import Category, FindingIn, Severity
from worker.jobs.access import body as bodies
from worker.jobs.access.guard import Seen
from worker.jobs.access.personal import kinds as personal_kinds
from worker.jobs.access.rules import template
from worker.jobs.access.verdict import NO_LOGIN, OTHER_ACCOUNT, WORTH_A_LOOK, Verdict, marker_in
from worker.jobs.data_map.known import Known

CAN_READ = "access.other_account_can_read"
OPEN = "access.open_without_login"
SAME = "access.same_for_other_account"
IN_RESPONSE = "access.other_account_in_response"
MAX_URL = 500
MAX_IN_RESPONSE = 20
MARKER_WORDS = {"email": "email address", "user_id": "login name or user ID"}
WHY_WORDS = {
    "id": "an ID",
    "uuid": "a UUID",
    "token": "a long token",
    "email": "an email address",
    "own value": "account A's own login name, email or ID",
}
SUPABASE_NOTE = (
    " This is a Supabase REST endpoint ({table}): the request with account B's token went "
    "through the table's row-level security, so that policy doesn't keep A's rows from B."
)
SUPABASE_OPEN_NOTE = (
    " This is a Supabase REST endpoint ({table}): the request with only the public anon key "
    "went through the table's row-level security, so that policy lets anyone read these rows."
)
FIX_SERVER = (
    "On the server, before answering, check that the signed-in user owns the record: compare "
    "the record's owner with the user of the session, never with an ID taken from the address."
)
FIX_SUPABASE = (
    "Turn on row-level security for the table and add a select policy that only lets a user "
    "read their own rows, for example: using (auth.uid() = user_id)."
)
FIX_LOGIN = "Require a signed-in session for this address, then check that the user owns it."


def supabase_table(seen: Seen) -> str:
    """The table of a Supabase REST request, or "" when the address isn't one."""
    parts = urlsplit(seen.url)
    host = (parts.hostname or "").lower()
    if "/rest/v1/" not in parts.path:
        return ""
    if not host.endswith(".supabase.co") and "apikey" not in seen.sent:
        return ""
    return parts.path.split("/rest/v1/", 1)[1].split("/", 1)[0]


def _evidence(v: Verdict, salt: bytes) -> dict[str, Any]:
    seen = v.candidate.seen
    kind = seen.content_type

    def answer(asked: Any) -> dict[str, Any] | None:
        if asked is None:
            return None
        return {
            "status": asked.status,
            "bytes": len(asked.body),
            "fingerprint": bodies.fingerprint(salt, asked.body, kind) if asked.body else "",
        }

    return {
        "method": "GET",
        "address_holds": v.candidate.why,
        "content_type": kind.split(";", 1)[0][:80],
        "as_a": {
            "status": seen.status,
            "bytes": len(seen.body),
            "fingerprint": bodies.fingerprint(salt, seen.body, kind),
        },
        "as_b": answer(v.as_b),
        "no_session": answer(v.as_nobody),
        "same_answer_for": v.who,
        "proof": v.proof,
        "marker": v.marker,
        "personal_data": v.personal,
        "supabase_table": supabase_table(seen),
    }


def _proof_sentence(v: Verdict) -> str:
    if v.proof == "marker":
        return f" The answer holds account A's own {MARKER_WORDS.get(v.marker, 'details')}."
    if v.proof == "equivalent":
        return " Account B's own address of this kind gives a different answer, so this one is A's."
    return ""


def _one(v: Verdict, salt: bytes) -> FindingIn:
    seen = v.candidate.seen
    table = supabase_table(seen)
    holds = WHY_WORDS.get(v.candidate.why, "an ID")
    evidence = _evidence(v, salt)
    if v.kind == OTHER_ACCOUNT:
        summary = (
            f"Account A's pages fetched this address, which holds {holds}. Signed in as account "
            f"B, we asked for it and got the same answer A got.{_proof_sentence(v)}"
        ) + (SUPABASE_NOTE.format(table=table) if table else "")
        return FindingIn(
            check_id=CAN_READ,
            category=Category.security,
            severity=Severity.critical,
            title="Account B can read account A's data",
            location=seen.url[:MAX_URL],
            summary=summary,
            evidence=evidence,
            fix=FIX_SUPABASE if table else FIX_SERVER,
        )
    if v.kind == NO_LOGIN:
        summary = (
            f"Account A's pages fetched this address, which holds {holds}. Asked for with no "
            f"session at all, it gave the same answer A got.{_proof_sentence(v)}"
        ) + (SUPABASE_OPEN_NOTE.format(table=table) if table else "")
        return FindingIn(
            check_id=OPEN,
            category=Category.security,
            severity=Severity.critical,
            title="Account A's data is served without signing in",
            location=seen.url[:MAX_URL],
            summary=summary,
            evidence=evidence,
            fix=FIX_SUPABASE if table else FIX_LOGIN,
        )
    who = {"b": "account B", "nobody": "a request with no session"}.get(
        v.who, "account B and a request with no session"
    )
    data = ", ".join(f"{n} {kind}" for kind, n in sorted(v.personal.items())) or "no personal data"
    return FindingIn(
        check_id=SAME,
        category=Category.security,
        severity=Severity.info,
        title="It looks like another account can read this address",
        location=seen.url[:MAX_URL],
        summary=(
            f"Account A's pages fetched this address, which holds {holds}, and {who} got the "
            f"same answer ({data} in it). Nothing in the answer proves it is A's alone: it may be "
            "meant for everyone. Worth a look."
        ),
        evidence={**evidence, "possible": True},
        fix="If the answer is one user's own, " + FIX_SERVER[0].lower() + FIX_SERVER[1:],
    )


def replay_findings(verdicts: list[Verdict], salt: bytes) -> list[FindingIn]:
    return [_one(v, salt) for v in verdicts if v.kind in (OTHER_ACCOUNT, NO_LOGIN, WORTH_A_LOOK)]


def in_response_findings(
    reader: str,
    seen: list[Seen],
    other_markers: list[Known],
    skip: set[str],
    salt: bytes,
) -> list[FindingIn]:
    """Answers one account got that hold the other account's own values: one finding per kind
    of address. reader: "A" or "B". skip: addresses already flagged by the replay."""
    other = "B" if reader == "A" else "A"
    out: dict[str, FindingIn] = {}
    for s in seen:
        kind = template(s.url)
        if kind in out or s.url[:MAX_URL] in skip or len(out) >= MAX_IN_RESPONSE:
            continue
        if not 200 <= s.status < 300:
            continue
        if not bodies.is_data(s.content_type, urlsplit(s.url).path, s.body):
            continue
        marker = marker_in(s.body, other_markers)
        if not marker:
            continue
        table = supabase_table(s)
        note = (
            f" This is a Supabase REST endpoint ({table}): if these rows are private, the "
            "table's row-level security is off or its policy is too wide."
            if table
            else ""
        )
        out[kind] = FindingIn(
            check_id=IN_RESPONSE,
            category=Category.security,
            severity=Severity.medium,
            title=f"It looks like account {reader} receives account {other}'s details",
            location=s.url[:MAX_URL],
            summary=(
                f"Signed in as account {reader}, the app's own pages fetched this address and "
                f"the answer held account {other}'s {MARKER_WORDS.get(marker, 'details')}. "
                f"That is fine where {other} chose to share it (a team, a public profile); "
                f"otherwise the app sends one user's data to another.{note}"
            ),
            evidence={
                "method": "GET",
                "status": s.status,
                "bytes": len(s.body),
                "content_type": s.content_type.split(";", 1)[0][:80],
                "fingerprint": bodies.fingerprint(salt, s.body, s.content_type),
                "marker": marker,
                "personal_data": personal_kinds(s.body.decode("utf-8", "ignore")),
                "supabase_table": table,
                "possible": True,
            },
            fix=(
                "Answer with the signed-in user's own records only, and leave other users' "
                "email addresses and IDs out of lists unless the page needs to show them."
            ),
        )
    return list(out.values())
