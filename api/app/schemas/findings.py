"""Shapes for findings (issues), their timeline, status changes and bulk actions.

Uses: pydantic, core.codes, core.confidence. Used by: app.routes.issues, app.services.reports.
"""

from datetime import date, datetime
from functools import lru_cache
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field, field_validator

from core.codes import resolve
from core.confidence import word

# code, owasp, cwe and nist all read the code; one lookup (and one "no code" log line) per kind.
_code = lru_cache(maxsize=4096)(resolve)


class FindingEventOut(BaseModel):
    """One line of an issue's timeline: something that happened, or (kind "note") a note a person
    left, with its plain text, id and author. The author is a user id and name, never an email."""

    model_config = ConfigDict(from_attributes=True)
    kind: str
    at: datetime
    note_id: int | None = None
    text: str = ""
    user_id: int | None = None
    user_name: str = ""


class GithubIssueLink(BaseModel):
    number: int
    url: str


class TrackerIssueLink(BaseModel):
    """An issue SecFlash opened in Linear or Jira."""

    tracker: str
    key: str
    url: str


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    app_id: int
    app_name: str = ""
    scan_id: int | None
    source: str
    check_id: str
    category: str
    severity: str
    title: str
    location: str
    summary: str
    evidence: dict[str, Any]
    fix: str
    status: str
    ignored_reason: str
    first_seen: datetime
    last_seen: datetime
    fixed_at: datetime | None
    # Marked fixed by a person; the next scan of its check confirms it or reopens it.
    manual_fixed: bool = False
    # Who works it (a user id and their name), and while snoozed, until when and why.
    assignee_id: int | None = None
    assignee_name: str = ""
    snoozed_until: datetime | None = None
    snooze_reason: str = ""
    # How sure it is true (core.confidence): proven, strong, plausible or weak, why in one line,
    # and what is missing for a higher level ("" when nothing recorded could raise it).
    confidence: Literal["proven", "strong", "plausible", "weak"] = "plausible"
    confidence_reason: str = ""
    confidence_hint: str = ""
    # The GitHub issue SecFlash opened for it (App settings → GitHub issues), if any.
    github_issue: GithubIssueLink | None = None
    tracker_issue: TrackerIssueLink | None = None

    @field_validator("confidence", mode="before")
    @classmethod
    def _level_word(cls, v: object) -> object:
        """The row stores the level as a number; the API gives the word."""
        return v if isinstance(v, str) else word(v if isinstance(v, int) else None)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def code(self) -> str | None:
        """The SecFlash code of this kind of finding (core.codes)."""
        c = _code(self.check_id, self.category)
        return c.code if c else None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def owasp(self) -> list[str]:
        """The OWASP Top 10 category ids of its code ("A05"; core.codes.owasp has the edition)."""
        c = _code(self.check_id, self.category)
        return list(c.owasp) if c else []

    @computed_field  # type: ignore[prop-decorator]
    @property
    def cwe(self) -> list[int]:
        """CWE numbers of its code, where one clearly fits."""
        c = _code(self.check_id, self.category)
        return list(c.cwe) if c else []

    @computed_field  # type: ignore[prop-decorator]
    @property
    def nist(self) -> list[str]:
        """NIST SP 800-53 Rev. 5 control ids of its code ("SC-8(1)"; core.codes.controls)."""
        c = _code(self.check_id, self.category)
        return list(c.nist) if c else []


class FindingDetail(FindingOut):
    timeline: list[FindingEventOut] = []


class FindingStatusUpdate(BaseModel):
    # fixed = "Mark as fixed": the next scan of its check confirms it or reopens it.
    # expected = "Mark as expected": hidden from the open lists until brought back; no reason.
    # snoozed = "Snooze": hidden until the day in `until`, then open again; reason is optional.
    status: Literal["open", "ignored", "fixed", "expected", "snoozed"]
    reason: str = ""
    until: date | None = None


class FindingPage(BaseModel):
    items: list[FindingOut]
    total: int
    # Matching issues per severity, ignoring the severity filter (the Issues page's counts).
    by_severity: dict[str, int] = {}


BULK_MAX = 500


class BulkIssueAction(BaseModel):
    action: Literal["recheck", "ignore", "expect", "reopen", "fix", "snooze", "assign", "unassign"]
    ids: list[int] = Field(min_length=1, max_length=BULK_MAX)
    reason: str = Field(default="", max_length=2000, description="Why, for ignore or snooze")
    until: date | None = Field(default=None, description="The day a snooze ends")
    assignee_id: int | None = Field(default=None, description="The person, for assign")


NOTE_MAX = 1000


class NoteIn(BaseModel):
    text: str = Field(min_length=1, max_length=NOTE_MAX)


class AssigneeIn(BaseModel):
    user_id: int | None = None  # None: unassign


class Person(BaseModel):
    id: int
    name: str


class BulkSkip(BaseModel):
    id: int
    reason: str


class BulkIssueResult(BaseModel):
    action: str
    # Issues whose status changed, or that a started re-check covers.
    changed: int
    skipped: list[BulkSkip] = []
    scan_ids: list[int] = []
