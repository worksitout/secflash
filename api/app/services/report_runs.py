"""What ran in a scan, one line per check, and how each one ended. classify() sorts a job into
done, blocked (the host's firewall), partial (ran out of time, or some parts failed), crashed (an
error or out of memory), setup (something to set up first), not_applicable (doesn't apply to this
app) or failed, from the job's status, its last error and its stored result. The report shows each
kind with its own icon, words and action, in the subgroup it belongs to and in "What ran". Raw
errors with a clear meaning (an HTTP 403 from Google, a missing branch) become plain words with the
fix (app.services.plain_errors); an error about one part only (real-visitor data) names that part.
A check whose result says the site's firewall blocked the visit (worker.jobs.visit_block) is
blocked and didn't look: its subgroups show "Couldn't check" with the way out, and no pass.
So is a logged-in visit that couldn't sign in (app.services.access_check).
Uses: core.checks, app.models, app.services (plain_errors, visit_state, access_check). Used by:
app.services.reports, app.services.report_groups.
"""

import re
from dataclasses import dataclass, field
from typing import Any

from app.models import Job
from app.services import access_check, visit_state
from app.services.check_results import BLOCKED as BLOCKED_KEY
from app.services.plain_errors import plain_error, plain_errors
from core.checks import CHECKS

DONE, BLOCKED, PARTIAL, CRASHED = "done", "blocked", "partial", "crashed"
SETUP, NOT_APPLICABLE, FAILED = "setup", "not_applicable", "failed"
# Worst first: a subgroup fed by several checks shows its worst outcome.
ORDER = [CRASHED, FAILED, SETUP, BLOCKED, PARTIAL, NOT_APPLICABLE, DONE]
HOST_BLOCK_DOCS = "/docs/host-firewall-blocks"
CRUX_SUBGROUP = 400  # Speed's "Real visitors (Chrome)"

# (pattern in the error or skip reason, what to set up, where)
_SETUP: list[tuple[str, str, str]] = [
    (r"google api key", "Add your Google API key", "?integrations=google"),
    (r"github repo", "Connect a GitHub repo", "app-settings"),
    (r"openapi", "Set the app's OpenAPI file", "app-settings"),
    (r"two test accounts", "Add two test accounts", "app-settings"),
    (r"test (login|account)", "Add a test login", "app-settings"),
    (r"not installed in the worker|not configured on this server", "Finish the install", "/docs"),
    (r"repo is over", "Use a smaller repo", "app-settings"),
]
_NOT_APPLICABLE: list[tuple[str, str]] = [
    (r"not an ip|not a domain name", "Needs a domain name; this app is an IP address."),
    (r"outside the scan scope", "Every page it would check is outside the scan scope."),
    (r"no page visit", "Needs the page visit, which didn't run in this report."),
    (r"ssrf guard", "The address points at a private network, which SecFlash never scans."),
]
_OOM = re.compile(r"out of memory|memoryerror|exit 137|oom|killed", re.IGNORECASE)


@dataclass
class Outcome:
    kind: str
    label: str
    note: str = ""
    # {"label", "to"} (a page of ours), {"label", "href"} (outside) or {"label", "rerun": kind}
    action: dict[str, str] | None = None
    progress: str = ""  # how far a partial run got, e.g. "378 of 379 names checked"
    # "only_subgroups": the subgroups it is about; "looked": False when it saw nothing at all.
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def looked(self) -> bool:
        return bool(self.extra.get("looked", True))

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "label": self.label,
            "note": self.note[:1].upper() + self.note[1:],
            "action": self.action,
            "progress": self.progress,
        }


def _first_line(text: str) -> str:
    line = (text or "").strip().splitlines()[0] if (text or "").strip() else ""
    return re.sub(r"^\w+(Error|Exception): ", "", line)[:240]


def classify(
    job: Job, data: dict[str, Any] | None, host_block: dict[str, Any] | None, app_id: int
) -> Outcome:
    """How one job of a scan ended. data is the check's stored result (None if it saved none)."""
    data = data or {}
    reason = _first_line(job.last_error) if job.status == "failed" else ""
    skipped = str(data.get("skipped") or "")
    text = (skipped or reason).lower()
    rerun = {"label": "Run again", "rerun": job.kind}
    if job.status == "failed" or skipped:
        for pattern, what, where in _SETUP:
            if re.search(pattern, text):
                to = f"/apps/{app_id}/settings" if where == "app-settings" else where
                return Outcome(SETUP, "Needs setup", skipped or reason, {"label": what, "to": to})
        for pattern, why in _NOT_APPLICABLE:
            if re.search(pattern, text):
                return Outcome(NOT_APPLICABLE, "Not applicable", why)
        if skipped:
            return Outcome(NOT_APPLICABLE, "Not applicable", skipped)
        err = job.last_error or ""
        plain = plain_error(reason, app_id) if reason else None
        if plain and plain.action:
            # A known error with a fix to make (a missing branch, an API not turned on).
            return Outcome(SETUP, "Needs setup", plain.text, plain.action)
        if plain:
            reason = plain.text
        if _OOM.search(err):
            note = "The check used more memory than the server had free and was stopped."
            return Outcome(CRASHED, "Ran out of memory", note, rerun)
        if "Traceback" in err or re.match(r"^\w+(Error|Exception)", err):
            return Outcome(CRASHED, "Crashed", reason or "The check stopped with an error.", rerun)
        return Outcome(FAILED, "Couldn't run", reason or "The check didn't finish.", rerun)
    blocked = data.get(BLOCKED_KEY)
    if isinstance(blocked, dict):
        # The firewall's page was all the check got: nothing was looked at.
        note = f"{visit_state.who(blocked)} blocked the visit ({blocked.get('evidence', '')}). "
        note += "Older issues stay open. " + visit_state.FIX
        action = {"label": "Set a request header", "to": visit_state.settings_link(app_id)}
        return Outcome(BLOCKED, "Couldn't check", note, action, extra={"looked": False})
    why = access_check.couldnt(data)
    if why:
        # The logged-in visit never got in (a failed sign-in): nothing was looked at.
        action = {
            "label": "Check the test accounts",
            "to": f"/apps/{app_id}/settings{access_check.SETTINGS_ANCHOR}",
        }
        note = f"{why} Older issues stay open."
        return Outcome(BLOCKED, "Couldn't check", note, action, extra={"looked": False})
    if host_block and host_block.get("check") == job.kind:
        docs = {"label": "How to let SecFlash through", "to": HOST_BLOCK_DOCS}
        who = visit_state.who(host_block)
        if job.kind == "load_test":
            first = data.get("first_blocked_at")
            after = first - 1 if isinstance(first, int) and first > 1 else data.get("requests")
            note = f"Blocked by {who}" + (f" after {after} requests" if after else "")
            return Outcome(BLOCKED, "Stopped", note + ". Capacity wasn't measured.", docs)
        return Outcome(
            BLOCKED,
            "Blocked",
            f"{who} blocked SecFlash ({host_block.get('evidence', '')}). Results "
            "after the block may be unreliable.",
            docs,
        )
    if data.get("partial"):
        checked, total = data.get("checked"), data.get("total")
        progress = f"{checked} of {total} checked" if checked is not None and total else ""
        if job.kind == "lookalike" and progress:
            progress = f"{checked} of {total} names checked"
        note = "Ran out of time; what it found so far is kept."
        return Outcome(PARTIAL, "Partial", note, rerun, progress)
    limit = data.get("limit")
    if isinstance(limit, dict) and limit.get("note"):
        # The check ran but looked at less than the whole (a cap, or nothing it could recognise):
        # it may report what it found, but not "passed" for the rest.
        return Outcome(
            PARTIAL,
            str(limit.get("label") or "Partial"),
            str(limit["note"]),
            rerun,
            str(limit.get("progress") or ""),
        )
    errors = [str(e) for e in data.get("errors") or [] if e]
    if errors:
        plains = plain_errors(errors, app_id)
        mapped = [p for p in plains if p.text not in errors]
        if not mapped:
            return Outcome(PARTIAL, "Partial", f"Some parts failed: {errors[0][:200]}", rerun)
        action = next((p.action for p in mapped if p.action), rerun)
        extra: dict[str, Any] = {}
        if all(p.part == "crux" for p in plains):
            extra["only_subgroups"] = [CRUX_SUBGROUP]  # only the real-visitor numbers are missing
        note = " ".join(p.text for p in plains[:2])
        return Outcome(PARTIAL, "Partial", note, action, extra=extra)
    note = ""
    if job.attempts > 1:
        first = "ran out of memory" if _OOM.search(job.last_error or "") else "failed"
        note = f"First try {first}; the next one finished."
    return Outcome(DONE, "Done", note)


def worst(outcomes: list[Outcome]) -> Outcome | None:
    """The outcome a subgroup shows when several of its checks ran (None when all were done)."""
    bad = [o for o in outcomes if o.kind != DONE]
    return min(bad, key=lambda o: ORDER.index(o.kind)) if bad else None


def duration_s(job: Job) -> int | None:
    start = job.locked_at or job.created_at
    if job.finished_at is None or start is None:
        return None
    return max(0, round((job.finished_at - start).total_seconds()))


def run_line(job: Job, outcome: Outcome, data: dict[str, Any] | None) -> dict[str, Any]:
    """One row of the report's What ran table."""
    note = outcome.progress or outcome.as_dict()["note"]
    if job.kind == "speed" and outcome.kind == DONE:
        devices = (data or {}).get("strategies") or []
        note = " and ".join(d.capitalize() if i == 0 else d for i, d in enumerate(devices))
    return {
        "kind": job.kind,
        "label": CHECKS[job.kind].label if job.kind in CHECKS else job.kind,
        "attack": job.kind in CHECKS and CHECKS[job.kind].attack,
        "duration_s": duration_s(job),
        "note": note,
        **{"outcome": outcome.as_dict()},
    }
