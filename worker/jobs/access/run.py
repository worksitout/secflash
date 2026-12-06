"""The logged-in visit as a job (kind "access_check"): can one signed-in user of the app read
another user's data? Signs in as test account A, then B (one Chromium at a time, each behind the
SSRF guard), reads the app's pages with GET only and the deny-list on, then asks for A's own
addresses as B and with no session (worker.jobs.access.replay).

Never "clean" without having looked: a failed sign-in, two accounts that are one, or the site's
firewall answering end as "couldn't check" with every older issue left open. An issue closes
only when its address was looked at again in this run. Secrets and bodies never reach the stored
result, a finding, the job's error or the log.
Uses: app.services.test_accounts, core (scope, targets), worker.jobs (app_header, base, save,
visit_block, data_map), worker.jobs.access (visit, replay, verdict, findings, record).
Used by: worker.jobs (handlers).
"""

import secrets as random
from typing import Any

from app.services import test_accounts
from app.services.access_check import COULDNT, SOURCE
from app.services.test_accounts import Account
from core.findings import FindingIn
from core.request_header import origin_of
from core.scope import in_scope, parse_patterns
from core.targets import TargetBlocked, check_url
from worker import cancel
from worker.jobs.access import record
from worker.jobs.access.findings import in_response_findings, replay_findings
from worker.jobs.access.replay import replay
from worker.jobs.access.verdict import ASKED, FLAGGED, SETTLED, markers
from worker.jobs.access.visit import AccountVisit, visit_as
from worker.jobs.app_header import header_for
from worker.jobs.base import JobContext, JobSkipped, site_of
from worker.jobs.data_map.build import build
from worker.jobs.data_map.known import known_values
from worker.jobs.save import SECRET_FIELDS, save
from worker.jobs.visit_block import save_blocked

NOTHING_TO_ASK = (
    "Signed in as both test accounts, but none of the addresses the app's pages fetched looks "
    "like one account's own (an ID in it), so there was nothing to ask for as the other account."
)
SAME_ACCOUNT = (
    "Test accounts A and B have the same login name, email or ID. They must be two different "
    "users of the app."
)


def _couldnt(ctx: JobContext, reason: str, account: str = "") -> None:
    """Couldn't check: nothing found, nothing passed, nothing closed."""
    data = {COULDNT: {"reason": reason, "account": account}}
    save(ctx, SOURCE, [], data, keep_open=lambda f: True)


def _authorizations(visit: AccountVisit) -> list[str]:
    seen = [h.get("authorization", "") for h in visit.sent_to.values()]
    return [a for a in (visit.account.authorization, *seen) if a]


def _sent_out(visits: list[AccountVisit], app_host: str) -> list[dict[str, Any]]:
    """The kinds of the accounts' own data seen leaving for another company while signed in
    (proven with the known value): company, kind and form, never the value."""
    proven = [s for v in visits for s in v.sightings if s.proof == "proven"]
    ips = {host: ip for v in visits for host, ip in v.host_ips.items()}
    built = build(proven, app_host=app_host, host_ips=ips, consent={}, searched=[], skipped=0)
    return [
        {k: flow[k] for k in ("destination", "kind", "hashed", "form")}
        for flow in built["flows"]
        if flow["proof"] == "proven"
    ]


def _visits(ctx: JobContext, accounts: tuple[Account, Account]) -> list[AccountVisit] | None:
    """Both accounts' visits, or None when one couldn't look (the reason is saved)."""
    app = ctx.app
    app_url, app_host = site_of(app)
    inc, excl = parse_patterns(app.scope_include), parse_patterns(app.scope_exclude)
    out: list[AccountVisit] = []
    for account in accounts:
        cancel.check()
        own: dict[str, str | None] = {
            ("email" if "@" in v else "user_id"): v for v in account.own_values()
        }
        visit = visit_as(
            account,
            app_url=app_url,
            app_host=app_host,
            allowed_ports=list(app.allowed_ports or []),
            header=header_for(app),
            pages=[p.url for p in app.pages],
            in_scope=lambda url: in_scope(url, inc, excl),
            known=known_values(own),
        )
        if visit.block is not None and not visit.pages:
            save_blocked(ctx, SOURCE, visit.block)
            return None
        if not visit.signed_in:
            reason = f"Couldn't sign in as test account {account.label}: {visit.failure}."
            _couldnt(ctx, reason, account.label)
            return None
        out.append(visit)
    return out


def _look(ctx: JobContext, accounts: tuple[Account, Account]) -> None:
    a, b = accounts
    app_url, app_host = site_of(ctx.app)
    inc, excl = parse_patterns(ctx.app.scope_include), parse_patterns(ctx.app.scope_exclude)
    a_values = {v.lower() for v in a.own_values()}
    b_values = {v.lower() for v in b.own_values()}
    if a_values & b_values:
        _couldnt(ctx, SAME_ACCOUNT)
        return
    visits = _visits(ctx, accounts)
    if visits is None:
        return
    va, vb = visits
    hidden = record.run_secrets(visits)
    a_markers = markers(a.own_values(), _authorizations(va), b_values)
    b_markers = markers(b.own_values(), _authorizations(vb), a_values)
    verdicts = replay(
        va,
        vb,
        a_markers=a_markers,
        own=a.own_values(),
        allowed_ports=list(ctx.app.allowed_ports or []),
        header=header_for(ctx.app),
        app_host=app_host,
        # The scan scope is about the app's own paths; an API on another host isn't in it.
        in_scope=lambda url: origin_of(url) != origin_of(app_url) or in_scope(url, inc, excl),
    )
    salt = random.token_bytes(16)  # lives for this run only: fingerprints can't be reversed
    findings: list[FindingIn] = replay_findings(verdicts, salt)
    flagged = {v.candidate.seen.url for v in verdicts if v.kind in FLAGGED}
    findings += in_response_findings("A", va.seen, b_markers, flagged, salt)
    taken = flagged | {f.location for f in findings}  # one finding per address
    findings += in_response_findings("B", vb.seen, a_markers, taken, salt)
    # An older issue closes only when its address was looked at again in this run.
    looked = {v.candidate.seen.url for v in verdicts if v.kind in SETTLED}
    looked |= {s.url for v in visits for s in v.seen} - {v.candidate.seen.url for v in verdicts}
    data: dict[str, Any] = {
        "accounts": {v.account.slot: record.account_summary(v) for v in visits},
        "answers": [row for v in visits for row in record.answers(v, salt)],
        "replay": record.replay_summary(verdicts),
        "sent_while_signed_in": _sent_out(visits, app_host),
        # Addresses that didn't open as a page (a download, a redirect to a deny-list address).
        # Not "errors": the report would read that as a check that partly failed.
        "not_opened": [f"account {v.account.label}: {e}" for v in visits for e in v.errors][:20],
    }
    if not any(v.kind in ASKED for v in verdicts):
        # Signed in, but no address to ask for as the other account: not a pass.
        data[COULDNT] = {"reason": NOTHING_TO_ASK, "account": ""}
    findings = [
        f.model_copy(update=record.hide(f.model_dump(include=SECRET_FIELDS), hidden))
        for f in findings
    ]
    save(
        ctx,
        SOURCE,
        findings,
        record.hide(data, hidden),
        keep_open=lambda f: f.location not in looked,
    )


def run_access_check(ctx: JobContext) -> None:
    app_url, _ = site_of(ctx.app)
    try:
        check_url(app_url + "/", ctx.app.allowed_ports)
    except TargetBlocked as exc:
        raise JobSkipped(f"blocked by the SSRF guard: {exc}") from exc
    accounts = test_accounts.load(ctx.db, ctx.app)
    if accounts is None:
        raise JobSkipped(test_accounts.NOT_SET)
    hidden = [s for account in accounts for s in account.secrets()]
    try:
        _look(ctx, accounts)
    except Exception as exc:
        # The worker logs and stores a failed job's error: it must not carry a secret. The
        # message is cut to its first line with every stored secret hidden, and the original
        # exception is dropped; where it happened (file and line) is kept.
        text = record.hide(str(exc).splitlines()[0][:300] if str(exc) else "", hidden)
        stopped = RuntimeError(f"the logged-in visit stopped: {type(exc).__name__}: {text}")
        raise stopped.with_traceback(exc.__traceback__) from None
