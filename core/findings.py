"""The one shared findings format: severity scale, categories and the Finding shape.

Every checker returns a list of FindingIn; app/services/findings.py stores them.
Uses: pydantic. Used by: worker/jobs/*, api/app/services, api/app/schemas.
Spec: docs/findings-format.md.
"""

import hashlib
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Severity(StrEnum):
    critical = "critical"  # Fix now
    medium = "medium"  # Fix soon
    info = "info"  # Good to know
    ok = "ok"  # Passing


SEVERITY_RANK = {Severity.critical: 3, Severity.medium: 2, Severity.info: 1, Severity.ok: 0}

# Evidence flag a checker sets when an open issue's higher rating comes from a change in how
# SecFlash rates, not from the app (worker.jobs.code_patterns.rating): app.services.findings
# stores the new rating without counting it as "got worse" (no alert, a snoozed issue sleeps
# on) and never stores the flag itself.
QUIET_RISE = "quiet_rise"


class Category(StrEnum):
    speed = "speed"
    security = "security"
    privacy = "privacy"
    uptime = "uptime"
    email = "email"
    scripts = "scripts"
    code = "code"  # from a scan of the app's GitHub repo
    store = "store"  # app store rules read from the repo; no score takes points for them
    re = "re"  # RE exposure: what a reverse engineer gets from the app


class FindingStatus(StrEnum):
    open = "open"
    fixed = "fixed"
    ignored = "ignored"  # accepted, with a reason
    expected = "expected"  # marked as expected: gone from the open lists, no reason needed
    snoozed = "snoozed"  # hidden until a date, then open again by itself


def fingerprint(app_id: int, check_id: str, location: str) -> str:
    """A finding's identity: one per problem per location per app."""
    return hashlib.sha256(f"{app_id}|{check_id}|{location}".encode()).hexdigest()


class FindingIn(BaseModel):
    """What a checker reports. One per problem per location."""

    check_id: str = Field(description="Stable id of the finding type, e.g. headers.hsts_missing")
    category: Category
    severity: Severity
    title: str
    location: str = Field(default="", description="URL, host or record the finding is about")
    summary: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)
    fix: str = ""

    def fingerprint(self, app_id: int) -> str:
        return fingerprint(app_id, self.check_id, self.location)
