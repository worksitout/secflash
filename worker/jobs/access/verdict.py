"""Decides what an answer to a replayed request means. Pure functions over bodies held in memory.

An address account A fetched that looks like A's own is asked for again as A (to see that the
answer is stable), as account B and with no session. "Proven" needs evidence that the answer is
A's: it holds a value only A has (its email, login name or user ID), or B's own version of the
same kind of address answers differently. Without that evidence the same answer for another
account is only "worth a look", and only when it holds personal data.
Uses: worker.jobs.access (body, personal, rules), worker.jobs.data_map.known.
Used by: worker.jobs.access (replay, findings, run).
"""

import base64
import json
from dataclasses import dataclass, field

from worker.jobs.access import body as bodies
from worker.jobs.access.guard import Seen
from worker.jobs.access.personal import kinds as personal_kinds
from worker.jobs.access.rules import template
from worker.jobs.data_map.known import Known

OTHER_ACCOUNT = "other_account"  # proven: B got A's answer
NO_LOGIN = "no_login"  # proven: nobody got A's answer
WORTH_A_LOOK = "worth_a_look"  # same answer for B or nobody, no proof that it is A's
REFUSED = "refused"  # B and nobody got something else: as it should be
SAME_FOR_ALL = "same_for_all"  # same answer, nothing personal, no proof: a shared resource
SHARED = "shared"  # B's own pages use this address too
UNSTABLE = "unstable"  # asking again as A gave another answer: nothing can be said
NOT_ASKED = "not_asked"  # B has no session at that host, or the cap was reached
FLAGGED = (OTHER_ACCOUNT, NO_LOGIN, WORTH_A_LOOK)
# Verdicts that needed the address asked for again as account B or as nobody.
ASKED = (*FLAGGED, REFUSED, SAME_FOR_ALL)
# Verdicts that say how the address behaves today; the others leave an older issue open.
SETTLED = (*FLAGGED, REFUSED, SAME_FOR_ALL, SHARED)
JWT_CLAIMS = {"sub": "user_id", "user_id": "user_id", "email": "email"}
JWT_CLAIMS["preferred_username"] = "user_id"


@dataclass
class Asked:
    """One replayed request's answer; the body stays in memory."""

    status: int | None
    body: bytes = field(default=b"", repr=False)

    @property
    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status < 300


@dataclass
class Candidate:
    seen: Seen  # what A got
    why: str  # why the address looks like A's own: id, uuid, token, email, own value


@dataclass
class Verdict:
    candidate: Candidate
    kind: str
    proof: str = ""  # "marker" (holds a value only A has) or "equivalent" (B's own differs)
    marker: str = ""  # the kind of value: email or user_id
    who: str = ""  # "b", "nobody" or "both": who got A's answer
    as_b: Asked | None = None
    as_nobody: Asked | None = None
    personal: dict[str, int] = field(default_factory=dict)


def jwt_values(authorization: str) -> dict[str, str]:
    """The user ID and email inside a bearer token (kind -> value); empty for anything else.
    Only read, in memory: the token itself is a secret."""
    token = authorization.partition(" ")[2] or authorization
    parts = token.split(".")
    if len(parts) != 3:
        return {}
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, UnicodeDecodeError):
        return {}
    if not isinstance(claims, dict):
        return {}
    out: dict[str, str] = {}
    for claim, kind in JWT_CLAIMS.items():
        value = claims.get(claim)
        if isinstance(value, str | int) and str(value):
            out.setdefault(f"{kind}:{claim}", str(value))
    return out


def markers(own: list[str], authorizations: list[str], others: set[str]) -> list[Known]:
    """The values that mark an answer as one account's: what the admin gave and what its
    bearer tokens say, minus anything the other account has too."""
    values: dict[str, str] = {}
    for value in own:
        values.setdefault(value.strip().lower(), "email" if "@" in value else "user_id")
    for authorization in authorizations:
        for key, value in jwt_values(authorization).items():
            values.setdefault(value.strip().lower(), key.split(":", 1)[0])
    found = [Known.of(kind, value) for value, kind in values.items() if value not in others]
    return [k for k in found if k is not None]


def marker_in(body: bytes, known: list[Known]) -> str:
    """The kind of the first of these values the body holds as plain text, or ""."""
    text = body.decode("utf-8", "ignore").lower()
    return next((k.kind for k in known if k.plain in text), "")


def _text(body: bytes) -> str:
    return body.decode("utf-8", "ignore")


def has_equivalent(cand: Candidate, a_seen: list[Seen], b_seen: list[Seen]) -> bool:
    """Does B have its own version of this kind of address (same shape, another ID) with a
    different answer, while the two accounts' pages share no address of this kind at all? Shared
    ones (a catalogue both browse) mean the kind of address isn't one user's own."""
    kind = template(cand.seen.url)
    mine = {s.url for s in a_seen if template(s.url) == kind}
    theirs = [s for s in b_seen if template(s.url) == kind and 200 <= s.status < 300]
    if not theirs or mine & {s.url for s in theirs}:
        return False
    return any(
        not bodies.same(cand.seen.body, other.body, cand.seen.content_type) for other in theirs
    )


def judge(
    cand: Candidate,
    again: Asked,
    as_b: Asked | None,
    as_nobody: Asked,
    *,
    a_markers: list[Known],
    equivalent: bool,
) -> Verdict:
    """What the three answers say about one address of account A."""
    mine, kind = cand.seen.body, cand.seen.content_type
    out = Verdict(cand, UNSTABLE, as_b=as_b, as_nobody=as_nobody)
    if not again.ok or not bodies.same(mine, again.body, kind):
        return out
    to_nobody = as_nobody.ok and bodies.same(mine, as_nobody.body, kind)
    to_b = as_b is not None and as_b.ok and bodies.same(mine, as_b.body, kind)
    if not to_nobody and not to_b:
        out.kind = NOT_ASKED if as_b is None else REFUSED
        return out
    out.who = "both" if to_nobody and to_b else "nobody" if to_nobody else "b"
    got = as_nobody.body if to_nobody else as_b.body if as_b is not None else b""
    marker = marker_in(mine, a_markers)
    out.personal = personal_kinds(_text(mine))
    if marker and marker_in(got, a_markers):
        out.kind, out.proof, out.marker = (
            (NO_LOGIN if to_nobody else OTHER_ACCOUNT),
            "marker",
            marker,
        )
    elif equivalent and not to_nobody:
        out.kind, out.proof = OTHER_ACCOUNT, "equivalent"
    elif equivalent or out.personal:
        out.kind = WORTH_A_LOOK
        out.proof = "equivalent" if equivalent else ""
    else:
        out.kind = SAME_FOR_ALL
    return out
