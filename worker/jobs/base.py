"""What every job handler receives: the db session, the job, its app and its scan, and site_of(),
the app's website address for checks that need one (a repo-only app has none).

Uses: app.models. Used by: worker.main, every handler in worker/jobs.
"""

from dataclasses import dataclass

from sqlalchemy.orm import Session

from app.models import App, Job, Scan


class JobSkipped(Exception):
    """Raised when a job can't run for a reason that retrying won't fix."""


NO_SITE = (
    "This app has no website address, so this check can't run. A repo-only app gets the code "
    "scan only."
)


def site_of(app: App) -> tuple[str, str]:
    """The app's website address (origin) and host. A repo-only app has neither: JobSkipped, so
    a web check that reached one anyway fails with a plain reason instead of crashing."""
    if not app.url or not app.host:
        raise JobSkipped(NO_SITE)
    return app.url, app.host


@dataclass
class JobContext:
    db: Session
    job: Job
    app: App
    scan: Scan | None
