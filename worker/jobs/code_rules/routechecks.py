"""The three route rules, run on the handlers worker.jobs.code_rules.handlers cut out: a handler
that spends money or touches private data with no sign of a login check (no_auth), a payment
webhook that never verifies its signature (webhook_unsigned), and a login, sign-up, reset or
one-time-code route with no sign of a limiter (no_rate_limit). Each is a guess from text, so each
leans to silence: a word that could be the check counts as the check, and a route a middleware,
a mounted check or a rule file covers is left out. What it counts as evaluated is returned too,
so the scan can say "passed" only for kinds it really looked at.
Uses: worker.jobs.code_rules.{signals,facts,handlers,model}, core.findings.
Used by: worker.jobs.code_rules.
"""

from core.findings import Severity
from worker.jobs.code_rules import signals
from worker.jobs.code_rules.facts import Facts
from worker.jobs.code_rules.handlers import Unit, line_of
from worker.jobs.code_rules.model import Place

WRITES = {"POST", "PUT", "PATCH", "DELETE", "Any"}


def _label(u: Unit) -> str:
    return u.path if u.method == "Any" else f"{u.method} {u.path}"


def no_auth(u: Unit, facts: Facts) -> tuple[bool, Place | None]:
    """(was it evaluated, the place when it looks open). Edge functions and server actions are
    left out: Supabase checks the token of an edge function itself unless config.toml turns it
    off, and an action's login is its own business."""
    if u.kind in ("edge", "action") or signals.PUBLIC_PATH.search(u.path):
        return False, None
    if signals.WEBHOOK_PATH.search(u.path) or signals.PAYMENT_EVENT.search(u.text):
        return False, None
    found = signals.sensitive_calls(u.text, u.file_text, u.python)
    if not found:
        return False, None
    if u.auth_covered or signals.AUTH.search(u.text) or facts.auth_covers(u.rel, u.path):
        return True, None
    at, what = found[0]
    line = u.line + line_of(u.text, at) - 1
    return True, Place("no_auth", u.rel, line, f"{_label(u)} {what}")


def webhook(u: Unit) -> tuple[bool, Place | None]:
    if u.kind in ("action",) or u.method not in WRITES:
        return False, None
    hooky = signals.WEBHOOK_PATH.search(u.path) or signals.WEBHOOK_PATH.search(u.rel)
    if not (hooky or signals.PAYMENT_EVENT.search(u.file_text)):
        return False, None
    provider = signals.provider_in(u.file_text)
    if not provider or not (hooky or signals.PAYMENT_EVENT.search(u.file_text)):
        return False, None
    if signals.SIGNATURE_CHECK.search(u.file_text):
        return True, None
    what = f"{_label(u)} looks like a {provider} webhook and never checks the signature"
    return True, Place("webhook_unsigned", u.rel, u.line, what, Severity.medium)


def rate_limit(u: Unit, facts: Facts) -> tuple[bool, Place | None]:
    if u.method not in WRITES or u.kind == "edge":
        return False, None
    login_route = signals.LOGIN_PATH.search(u.path) and signals.LOGIN_WORDS.search(u.text)
    if u.kind != "action" and not login_route:
        return False, None
    # Behind a session and reading nothing from the request (it starts a 2FA setup, say): no
    # password or code goes in, so it isn't a route someone can guess against.
    session = u.auth_covered or signals.AUTH.search(u.text)
    js = u.kind != "action" and not u.python
    if js and session and not signals.TAKES_INPUT.search(u.text):
        return False, None
    if (
        signals.LIMITER.search(u.file_text)
        or signals.LIMITER.search(u.text)
        or facts.limit_covers(u.rel, u.path)
    ):
        return True, None
    what = f"{_label(u)} takes logins or codes with no limit on how often"
    if u.kind == "action":
        what = f"the login action in {u.rel} has no limit on how often it runs"
    return True, Place("no_rate_limit", u.rel, u.line, what, Severity.info)


def check(units: list[Unit], facts: Facts) -> tuple[list[Place], dict[str, int]]:
    """(places, how many handlers each kind looked at)."""
    places: list[Place] = []
    seen_webhook: set[tuple[str, str]] = set()
    looked = {"no_auth": 0, "webhook_unsigned": 0, "no_rate_limit": 0}
    for u in units:
        for kind, result in (
            ("no_auth", no_auth(u, facts)),
            ("no_rate_limit", rate_limit(u, facts)),
            (
                "webhook_unsigned",
                webhook(u) if (u.rel, u.path) not in seen_webhook else (False, None),
            ),
        ):
            done, place = result
            if kind == "webhook_unsigned" and done:
                seen_webhook.add((u.rel, u.path))
            looked[kind] += int(done)
            if place:
                places.append(place)
    return places, looked
