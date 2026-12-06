"""Helper every check uses to finish: store findings and the raw result together (with the
passing results, which aren't findings, kept in the result as "passed"). Nothing is saved once the
job's scan was cancelled (worker.cancel): a stopped tool's empty output must not close issues.
The app's custom request header value never reaches the database: should a tool echo it back
(an evidence string, a reflected header), it is replaced by [hidden] first.

Uses: app.services.findings, app.models.CheckResult, worker.cancel, worker.jobs.app_header,
core.request_header. Used by: worker/jobs/*.
"""

from collections.abc import Callable, Iterable
from typing import Any

from app.models import CheckResult, Finding
from app.services.findings import RecordOutcome, record_results
from core.findings import FindingIn
from core.request_header import redact
from worker import cancel
from worker.jobs.app_header import header_for
from worker.jobs.base import JobContext

# The finding fields that hold text from the scanned site or a tool.
SECRET_FIELDS = {"title", "location", "summary", "evidence", "fix"}


def save(
    ctx: JobContext,
    source: str,
    findings: list[FindingIn],
    data: dict[str, Any],
    *,
    scope_prefix: str | None = None,
    unchecked_pages: Iterable[str] = (),
    unchecked_checks: Iterable[str] = (),
    keep_open: Callable[[Finding], bool] | None = None,
    out_of_scope: Callable[[Finding], bool] | None = None,
    findings_source: str | None = None,
) -> RecordOutcome:
    """findings_source: file the findings under another check's source (the result row keeps
    `source`), for a run that only adds to what that check found."""
    cancel.check()
    header = header_for(ctx.app)
    if header is not None:
        data = redact(data, header.value)
        findings = [
            f.model_copy(update=redact(f.model_dump(include=SECRET_FIELDS), header.value))
            for f in findings
        ]
    passed = [{"check_id": f.check_id, "title": f.title} for f in findings if f.severity == "ok"]
    if passed:
        # Passing results aren't findings; the report lists them under "checks passed".
        data = {**data, "passed": passed}
    ctx.db.add(
        CheckResult(
            app_id=ctx.app.id,
            scan_id=ctx.scan.id if ctx.scan else None,
            source=source,
            data=data,
        )
    )
    out = record_results(
        ctx.db,
        ctx.app,
        findings_source or source,
        findings,
        scan=ctx.scan,
        scope_prefix=scope_prefix,
        unchecked_pages=unchecked_pages,
        unchecked_checks=unchecked_checks,
        keep_open=keep_open,
        out_of_scope=out_of_scope,
    )
    if ctx.scan is not None:
        # What this check found, kept on the scan so the Scan page can show it per check.
        summary = dict(ctx.scan.summary or {})
        checks = dict(summary.get("checks", {}))
        checks[source] = {
            "new": len(out.new),
            "fixed": len(out.fixed),
            "came_back": len(out.came_back),
            "still_open": len(out.still_open),
        }
        summary["checks"] = checks
        ctx.scan.summary = summary
        ctx.db.flush()
    return out
