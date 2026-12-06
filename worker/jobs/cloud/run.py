"""Runs one hosting check on the job queue and keeps the newest result per provider. A check that
fails says why and keeps the last good findings. New issues alert once, skipping what's marked as
expected; a provider's first good check stays quiet, like an app's first scan. Each connected
provider runs on its own timer (daily unless someone set another, app.services.schedules), or on
request. A provider answering nonsense is one more plain failure, and a check whose worker died is
closed on the next pass, so no card stays on "running". Results are one per check_id and location.
A part of a check that needs more permission keeps the findings it had. GitHub's check is told
which repos to read: those of the apps anything may check (not pending, paused or previews).
A good check also records what changed in the watched settings since the last good one
(worker.jobs.cloud.changes), and notes each app address in the account that no app in SecFlash
covers (worker.jobs.cloud.found).

Uses: app.models (CloudCheck, Job), app.services (alerts, alert_texts, app_gate, cloud_found,
expected_items,
schedules, settings), worker.jobs.cloud (its providers, changes, found), worker.queue.
Used by: worker.main, worker.scheduling, worker.light, app.routes.cloud.
"""

import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import CloudCheck, Job
from app.services import schedules
from app.services.alert_texts import render
from app.services.alerts import create_alert, enabled_kinds
from app.services.app_gate import watched_apps
from app.services.cloud_found import app_hosts
from app.services.expected_items import cloud_scope, marked, result_key
from app.services.repo_hosts import github_repo
from app.services.settings import get_setting, is_set
from core.findings import SEVERITY_RANK, Severity
from worker.jobs.base import JobSkipped
from worker.jobs.cloud import PROVIDERS, Provider, changes
from worker.jobs.cloud.base import CloudError
from worker.jobs.cloud.found import not_in_secflash
from worker.queue import enqueue

log = logging.getLogger("secflash.worker.cloud")

KIND = "cloud_check"
ALERT_KIND = "cloud_new_issue"
ALERT_SEVERITIES = {"critical", "medium"}
STOPPED = "The check stopped before it finished. Run it again."


def _waiting(db: Session, provider: str) -> bool:
    jobs = db.scalars(select(Job).where(Job.kind == KIND, Job.status.in_(("queued", "running"))))
    return any(job.payload.get("provider") == provider for job in jobs)


def start_check(db: Session, provider: str) -> None:
    """Queue a check unless one already waits."""
    if not _waiting(db, provider):
        enqueue(db, KIND, {"provider": provider}, max_attempts=1)


def _close_stopped(db: Session) -> None:
    """A row still "running" with no job behind it lost its worker mid-check. It counts as checked
    now, so it waits for its next turn like any failed check."""
    for row in db.scalars(select(CloudCheck).where(CloudCheck.status == "running")):
        if not _waiting(db, row.provider):
            row.status, row.error, row.checked_at = "failed", STOPPED, utcnow()


def queue_due_cloud_checks(db: Session) -> None:
    now = utcnow()
    _close_stopped(db)
    for provider, info in PROVIDERS.items():
        if not is_set(db, info.secret):
            continue
        every = schedules.every(db, schedules.cloud_key(provider))
        if every is None:
            continue
        row = db.get(CloudCheck, provider)
        if row is None or row.checked_at is None or row.checked_at < now - every:
            start_check(db, provider)
    db.commit()


def _alert_new(
    db: Session,
    provider: str,
    info: Provider,
    before: list[dict[str, Any]],
    after: list[dict[str, Any]],
) -> None:
    skip = {result_key(f) for f in before} | marked(db, cloud_scope(provider))
    new = [f for f in after if f.get("severity") in ALERT_SEVERITIES and result_key(f) not in skip]
    if not new or ALERT_KIND not in enabled_kinds(db):
        return
    critical = any(f.get("severity") == "critical" for f in new)
    title, message = render(
        db,
        ALERT_KIND,
        "one" if len(new) == 1 else "many",
        account=info.name,
        count=len(new),
        issue=str(new[0].get("title", "")),
        issues="; ".join(str(f.get("title", "")) for f in new[:5]),
    )
    create_alert(db, ALERT_KIND, title, message, severity="critical" if critical else "medium")


def _held(before: list[dict[str, Any]], skipped: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Earlier findings of the parts this check may not read: unknown now, not fixed."""
    ids = [str(i) for part in skipped for i in part.get("ids") or []]

    def held(check_id: str) -> bool:
        return any(check_id == i or (i.endswith(".") and check_id.startswith(i)) for i in ids)

    return [f for f in before if held(str(f.get("check_id", "")))]


def _results(
    findings: list[Any], before: list[dict[str, Any]], data: dict[str, Any]
) -> list[dict[str, Any]]:
    """What to save: one per check_id and location (the key marks and alerts go by), worst first."""
    found = _held(before, data.get("skipped") or [])
    found += [f.model_dump(mode="json") for f in findings]
    by_key = {result_key(f): f for f in found}
    return sorted(by_key.values(), key=lambda f: -SEVERITY_RANK[Severity(f["severity"])])


def _run(db: Session, provider: str, info: Provider) -> tuple[list[Any], dict[str, Any]]:
    token = get_setting(db, info.secret)
    if not token:
        raise CloudError("No token is saved.")
    if provider == "vercel":
        return info.check(token, get_setting(db, "vercel_team_id"))
    if provider == "coolify":
        return info.check(token, get_setting(db, "coolify_url"))
    if provider == "tailscale":
        return info.check(token, get_setting(db, "tailscale_client_id"))
    if provider == "stripe":
        return info.check(token, app_hosts(db))
    if provider == "github":
        repos = {r for app in watched_apps(db) if (r := github_repo(app))}
        return info.check(token, sorted(repos))
    return info.check(token)


def run_cloud_check(db: Session, job: Job) -> None:
    provider = str(job.payload.get("provider"))
    info = PROVIDERS.get(provider)
    if info is None:
        raise JobSkipped(f"unknown provider {provider}")
    row = db.get(CloudCheck, provider)
    if row is None:
        row = CloudCheck(provider=provider)
        db.add(row)
    first = not row.data  # only a good check saves it; failed ones have nothing to compare with
    row.status, row.error = "running", ""
    before = list(row.findings or [])
    db.commit()
    row.checked_at = utcnow()
    try:
        findings, data = _run(db, provider, info)
    except CloudError as exc:
        row.status, row.error = "failed", str(exc)[:500]
        db.commit()
        return
    except Exception as exc:  # an API answering null or a string; its text may hold the token
        log.warning("cloud check %s failed: %s", provider, type(exc).__name__)
        db.rollback()
        row.checked_at = utcnow()
        row.status, row.error = "failed", "The service's answer couldn't be read."
        db.commit()
        return
    findings = [*findings, *not_in_secflash(provider, data.get("found") or [], app_hosts(db))]
    row.findings = _results(findings, before, data)
    changes.record(db, provider, info.name, row.data or {}, data, row.checked_at)
    row.data, row.status = data, "done"
    if not first:
        _alert_new(db, provider, info, before, row.findings)
    db.commit()
