"""Runs the templates a new nuclei-templates release added, once per app. The worker's housekeeping
notices a new release (queue_new_template_runs) and queues one "nuclei_new" job for each live
website app, a few minutes apart. The job is the exposed-files Nuclei run (same tag lists, so no
`cve` or attack-style template; same guard and header) over just the new
templates. Its findings are filed under the exposed check's source, so an issue is never filed
twice, and it closes nothing: it only looked at a few templates. It belongs to no report.
Uses: app.services (app_gate, schedules, settings), core.targets, worker.queue, worker.jobs
(app_header, base, save), worker.jobs.security (nuclei, nuclei_new, exposed).
Used by: worker.jobs (handler "nuclei_new"), worker.housekeeping.
"""

from datetime import timedelta

from sqlalchemy.orm import Session

from app.db import utcnow
from app.services import app_gate, schedules
from app.services.settings import get_setting
from core.config import get_settings
from core.targets import TargetBlocked, check_url_resolved
from worker import queue
from worker.jobs.app_header import header_for
from worker.jobs.base import JobContext, JobSkipped, site_of
from worker.jobs.save import save
from worker.jobs.security.exposed import SOURCE as EXPOSED
from worker.jobs.security.nuclei import execute, new_command, parse_nuclei, split_facts, unavailable
from worker.jobs.security.nuclei_new import new_templates, release_id

KIND = "nuclei_new"
# Apps are queued this far apart: one Nuclei run at a time in the main worker, and no burst of
# requests across every site at once.
SPREAD = timedelta(minutes=3)


def run_nuclei_new(ctx: JobContext) -> None:
    app = ctx.app
    closed = app_gate.refusal(ctx.db, app)
    if closed:
        raise JobSkipped(closed)
    app_url, _ = site_of(app)
    try:
        check_url_resolved(app_url + "/", app.allowed_ports)
    except TargetBlocked as exc:
        raise JobSkipped(f"blocked by the SSRF guard: {exc}") from exc
    why = unavailable()
    if why:
        raise JobSkipped(f"Nuclei can't run here: {why}")
    templates_dir = get_settings().nuclei_templates_dir
    release = release_id(templates_dir)
    files = new_templates(templates_dir)
    run_state, lines = "no new templates", []
    header = header_for(app)
    if files:
        run = execute(
            lambda _tpl, out_file, _tmp: new_command(app_url, files, out_file, header),
            header,
            keep_partial=True,
        )
        run_state, lines = run.state, run.lines
    save(
        ctx,
        KIND,
        split_facts(parse_nuclei(lines))[0],
        {"nuclei": run_state, "release": release, "templates": len(files), "results": len(lines)},
        findings_source=EXPOSED,
        keep_open=lambda _finding: True,  # a few templates say nothing about older findings
    )
    if run_state in ("ran", "no new templates"):
        app.nuclei_new_release = release  # a run that timed out is not tried again for this release


def queue_new_template_runs(db: Session) -> int:
    """Queue the new templates of a release the worker hasn't seen yet. Returns how many jobs.
    The first release it sees, and an app it has never seen, only get a mark: their full reports
    already ran every template."""
    release = release_id(get_settings().nuclei_templates_dir)
    seen = get_setting(db, schedules.NUCLEI_NEW_RELEASE)
    if not release or release == seen or not schedules.minutes(db, schedules.NUCLEI_NEW):
        return 0
    start, count = utcnow(), 0
    for app in app_gate.watched_apps(db):
        if not app.url:
            continue  # repo-only: nothing to request
        if not seen or app.nuclei_new_release is None:
            app.nuclei_new_release = release
        elif app.nuclei_new_release != release:
            job = queue.enqueue(db, KIND, {"app_id": app.id}, max_attempts=1)
            job.run_after = start + SPREAD * count
            count += 1
    schedules.note_nuclei_new(db, release)
    db.commit()
    return count
