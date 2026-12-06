"""Account emails (the link that confirms a new email address): queued as a job, so the request
never waits on a mail server; the worker sends it through the mail server in Settings →
Integrations (worker.jobs.deliver.send_account_email) and then forgets the link.

Uses: worker.queue. Used by: app.routes.account, worker.main.
"""

from sqlalchemy.orm import Session

from app.services.settings import is_set
from worker.queue import enqueue

KIND = "account_email"


def mail_is_set_up(db: Session) -> bool:
    """Whether SecFlash can send email (a mail server in Integrations)."""
    return is_set(db, "smtp_host")


def queue_email(db: Session, to: str, subject: str, body: str) -> None:
    enqueue(db, KIND, {"to": to, "subject": subject, "body": body}, max_attempts=3)
