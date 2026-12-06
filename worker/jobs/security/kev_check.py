"""Known-exploited holes on the live site: Nuclei's `kev` templates, which test for holes CISA lists
as used by real attackers. Attack-style and manual only (core.checks): these
templates send real exploit requests, so a person starts it from the dashboard after the warning,
and no schedule, MCP call or deploy hook can. The tag lists live in infra/nuclei/manual-*.txt and
only this check reads them (owner's OK under rule 15, 2026-11-07).

Every finding is critical: a match means a hole attackers already use answered on the site. A run
that didn't finish keeps what it found and closes nothing; Nuclei missing ends the job with a
plain reason, because "nothing found" would be a false all-clear.
Uses: core.findings, core.targets, worker.jobs (app_header, base, save, security.nuclei).
Used by: worker.jobs (kind "kev_check").
"""

from core.findings import Category, FindingIn, Severity
from core.targets import TargetBlocked, check_url_resolved
from worker.jobs.app_header import header_for
from worker.jobs.base import JobContext, JobSkipped, site_of
from worker.jobs.save import save
from worker.jobs.security.nuclei import (
    MANUAL_ALLOWED,
    execute,
    kev_command,
    parse_nuclei,
    read_tags,
    unavailable,
)

SOURCE = "kev_check"
PREFIX = "kev."


def to_findings(lines: list[str]) -> list[FindingIn]:
    out = []
    for f in parse_nuclei(lines):
        template = f.check_id.removeprefix("nuclei.")
        out.append(
            f.model_copy(update={"check_id": PREFIX + template, "severity": Severity.critical})
        )
    return out


def _passed(url: str) -> FindingIn:
    return FindingIn(
        check_id=f"{PREFIX}none",
        category=Category.security,
        severity=Severity.ok,
        title="No known-exploited hole answered the tests",
        location=url,
    )


def run_kev_check(ctx: JobContext) -> None:
    app = ctx.app
    app_url, _ = site_of(app)
    try:
        check_url_resolved(app_url + "/", app.allowed_ports)
    except TargetBlocked as exc:
        raise JobSkipped(f"blocked by the SSRF guard: {exc}") from exc
    why = unavailable()
    if why:
        raise JobSkipped(f"Nuclei can't run here: {why}")
    header = header_for(app)
    run = execute(
        lambda templates, out_file, _: kev_command(app_url, templates, out_file, header),
        header,
        keep_partial=True,
    )
    findings = to_findings(run.lines)
    if run.finished and not findings:
        findings = [_passed(app_url)]
    save(
        ctx,
        SOURCE,
        findings,
        {"nuclei": run.state, "results": len(run.lines), "tags": read_tags(MANUAL_ALLOWED)},
        unchecked_checks=[] if run.finished else [PREFIX],
    )
