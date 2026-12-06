"""Shapes of Monitoring's own API: one row of what changed, one pull request review, how the
hourly drift checks are doing, the setup steps with whether the wizard is finished, and what
is known about each app's code.

Uses: pydantic. Used by: app.routes.monitoring.
"""

from datetime import datetime

from pydantic import BaseModel


class FeedRow(BaseModel):
    # Unique within its source.
    id: int
    # "issue": a scan's issue appeared, was fixed or came back. "drift": the hourly look saw the
    # app itself change. "hosting": a hosting check saw a watched setting differ from the check
    # before.
    source: str
    # The issue; None for a drift or hosting row.
    finding_id: int | None
    # new, fixed or came_back; changed for a drift or hosting row.
    change: str
    # The issue's status now; empty for a drift or hosting row.
    status: str
    severity: str
    title: str
    # Its SF code.
    code: str
    # The app; None for a hosting row, which belongs to an account, not an app.
    app_id: int | None
    # The app's name; the provider's for a hosting row.
    app_name: str
    project: str
    repo: str
    at: datetime
    # A code scan started by a push found this.
    push: bool
    # That push's short commit; empty when it isn't known.
    commit: str
    # About a package in the repo.
    package: bool
    # A drift or hosting row's value before and now; empty for an issue.
    old_value: str
    new_value: str


class ReviewItem(BaseModel):
    # Its SF code.
    code: str
    severity: str
    title: str
    summary: str
    fix: str
    # The repo file it is in (the lockfile for a package) and the line, when there is one.
    file: str
    line: int | None
    # The line on GitHub at the reviewed commit; empty when there is none.
    link: str
    dev_only: bool
    on_live_site: bool
    known_exploited: bool
    epss_percent: float | None


class ReviewPackage(BaseModel):
    ecosystem: str
    name: str
    version: str
    dev: bool
    # A changed package: the version before, and whether the first number went up.
    was: str = ""
    major: bool = False


class ReviewRow(BaseModel):
    id: int
    app_id: int
    app_name: str
    project: str
    repo: str
    # The pull request: its number, title, address on GitHub and the reviewed commit, short.
    number: int
    title: str
    url: str
    commit: str
    at: datetime
    # queued, running, done, or failed (the review couldn't run: error says why).
    status: str
    # pass or fail against the app's floor; empty until done.
    verdict: str
    error: str
    # The worst severity among what the change added; info when it added nothing.
    severity: str
    items: list[ReviewItem]
    # Items past the stored cap.
    more_items: int
    added: list[ReviewPackage]
    removed: list[ReviewPackage]
    changed: list[ReviewPackage]
    # The parts that couldn't be checked: Secrets, Risky code, Package changes, Known holes.
    unchecked: list[str]
    # Why the result didn't (all) reach the pull request; empty when it did.
    not_posted: str


class CodeIssues(BaseModel):
    critical: int = 0
    medium: int = 0
    info: int = 0


class CodeWatch(BaseModel):
    """One app with code, for Monitoring's Overview."""

    app_id: int
    # The newest code scan; None when a repo is linked and nothing scanned it yet.
    last_scan_at: datetime | None
    # Open issues the code scan found.
    open_issues: CodeIssues
    # Open advisories (affects or may affect) on the packages its code declares.
    advisories: int


class DriftUnread(BaseModel):
    app_id: int
    app_name: str
    at: datetime | None
    # What the last look at this app couldn't read: DNS, Certificate, Home page, Scripts.
    parts: list[str]


class DriftStatus(BaseModel):
    # The timer is off: nothing looks.
    off: bool
    # The newest look at any app.
    last_at: datetime | None
    unread: list[DriftUnread]


class SetupItem(BaseModel):
    id: str
    title: str
    detail: str
    done: bool
    href: str
    admin_only: bool
    optional: bool


class SetupStep(BaseModel):
    id: str
    title: str
    text: str
    done: bool
    items: list[SetupItem]


class MonitoringSetup(BaseModel):
    steps: list[SetupStep]
    finished: bool


class SetupFinished(BaseModel):
    finished: bool
