"""What the logged-in visit stores: per answer its address, method, status, size, content type, a
fingerprint that can't be turned back into the body, and the kinds of personal data in it with
counts. No body, no header, no cookie, no token. hide() takes every
secret of the run out of anything about to be stored, should one show up in an address.
Uses: core.request_header, worker.jobs.access (body, guard, personal, verdict, visit).
Used by: worker.jobs.access.run.
"""

from collections import Counter
from typing import Any
from urllib.parse import urlsplit

from core.request_header import redact
from worker.jobs.access import body as bodies
from worker.jobs.access.personal import kinds as personal_kinds
from worker.jobs.access.verdict import FLAGGED, Verdict
from worker.jobs.access.visit import AccountVisit

MAX_STORED = 300  # answers listed per account
MAX_URL = 500
MIN_SECRET = 8
MIN_COOKIE = 16  # shorter cookie values are settings ("dark", a language), not sessions


def run_secrets(visits: list[AccountVisit]) -> list[str]:
    """Every secret of this run: what the admin stored, and the session cookies and bearer
    tokens the browser got while signed in. Longest first, so a token inside a longer one is
    hidden whole."""
    found: set[str] = set()
    for v in visits:
        found.update(v.account.secrets())
        values = (str(c.get("value", "")) for c in v.cookies)
        found.update(value for value in values if len(value) >= MIN_COOKIE)
        for headers in v.sent_to.values():
            authorization = headers.get("authorization", "")
            found.update((authorization, authorization.partition(" ")[2]))
    return sorted((s for s in found if len(s) >= MIN_SECRET), key=len, reverse=True)


def hide(obj: Any, secrets: list[str]) -> Any:
    for secret in secrets:
        obj = redact(obj, secret)
    return obj


def answers(visit: AccountVisit, salt: bytes) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for seen in visit.seen:
        if not bodies.is_data(seen.content_type, urlsplit(seen.url).path, seen.body):
            continue
        if len(out) >= MAX_STORED:
            break
        out.append(
            {
                "account": visit.account.label,
                "url": seen.url[:MAX_URL],
                "method": "GET",
                "status": seen.status,
                "bytes": len(seen.body),
                "content_type": seen.content_type.split(";", 1)[0][:80],
                "fingerprint": bodies.fingerprint(salt, seen.body, seen.content_type),
                "personal_data": personal_kinds(seen.body.decode("utf-8", "ignore")),
            }
        )
    return out


def account_summary(visit: AccountVisit) -> dict[str, Any]:
    return {
        "signed_in": visit.signed_in,
        "method": visit.account.method,
        "pages": len(visit.pages),
        "answers": len(visit.seen) + visit.uncounted,
        "seconds": visit.seconds,
        "capped": visit.capped,
        # What the read-only rule stopped: requests that weren't GET, and deny-list addresses.
        "refused_requests": visit.refused_methods,
        "skipped_addresses": visit.refused_urls[:50],
        "blocked_pages": visit.blocked_pages,
    }


def replay_summary(verdicts: list[Verdict]) -> dict[str, int]:
    counts = Counter(v.kind for v in verdicts)
    return {
        "addresses": len(verdicts),
        "flagged": sum(counts[k] for k in FLAGGED),
        **{kind: n for kind, n in sorted(counts.items())},
    }
