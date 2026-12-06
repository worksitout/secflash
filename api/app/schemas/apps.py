"""Shapes for apps and their key pages.

Uses: pydantic. Used by: app.routes.apps, app.services.app_update, app.routes.app_copies,
app.routes.speed (the speed page picker).
"""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class AppCreate(BaseModel):
    """A website app (url, and optionally its repo) or a repo-only app (repo and no url)."""

    url: str | None = Field(
        default=None, description="Home page address, e.g. https://example.com; empty: repo only"
    )
    repo: str | None = Field(
        default=None,
        max_length=300,
        description='GitHub repo "owner/name"; with no url the app is repo-only (code scan only)',
    )
    repo_host: Literal["github", "gitlab", "bitbucket"] | None = Field(
        default=None, description="Where the repo lives; GitHub when not given"
    )
    name: str = Field(
        default="", max_length=255, description="Empty: the address's host, or the repo's name"
    )
    project_id: int | None = Field(default=None, description="Empty: the first project")


class AppDuplicate(BaseModel):
    url: str = Field(description="The copy's address; it must differ from every app's")
    name: str = Field(default="", max_length=255, description='Empty: "<name> (copy)"')
    project_id: int | None = Field(default=None, description="Empty: the same project")


class PreviewCreate(BaseModel):
    url: str = Field(description="The preview's address, e.g. https://pr-12-myapp.vercel.app")
    days: int | None = Field(
        default=None, ge=1, le=30, description="How long it lives; empty: the parent's setting"
    )


class AddressChange(BaseModel):
    url: str = Field(description="The app's new address, e.g. https://www.example.com")
    remove_custom_header: bool = Field(
        default=False,
        description="Remove the custom request header instead of sending it to the new address",
    )


class AddressChangeOut(BaseModel):
    """The app at its new address, and what moved with it."""

    app: "AppOut"
    old_url: str | None = Field(description="None when a repo-only app got its first address")
    pages_moved: int
    pages_dropped: list[str] = []
    issues_moved: int
    issues_kept: int = Field(description="Issues left at the old address (their new place had one)")
    custom_header: str = Field(description='"sent to <origin>", "removed" or empty')
    preview_patterns_dropped: list[str] = []
    settings_dropped: list[str] = []


class AppUpdate(BaseModel):
    name: str | None = None
    project_id: int | None = Field(default=None, description="Move the app to this project")
    schedule_hours: int | None = Field(
        default=None, ge=0, le=24 * 30, description="Hours between scheduled scans; 0 is off"
    )
    allowed_ports: list[int] | None = None
    dkim_selectors: list[str] | None = None
    key_pages: list[str] | None = Field(default=None, description="Full URLs on this app")
    repo: str | None = Field(default=None, description='"owner/name"; empty disconnects')
    repo_host: Literal["github", "gitlab", "bitbucket"] | None = Field(
        default=None, description="Where the repo in `repo` lives; GitHub when not given"
    )
    repo_branch: str | None = Field(default=None, description="Empty: the default branch")
    openapi_path: str | None = Field(default=None, description="OpenAPI file path or URL")
    graphql_url: str | None = Field(
        default=None,
        max_length=2048,
        description='GraphQL endpoint on the app\'s host: a path like "/graphql" or a full URL; '
        "empty clears",
    )
    test_login_url: str | None = None
    test_login_user: str | None = None
    test_login_pass: str | None = Field(default=None, description="Write-only; empty string clears")
    test_login_type: str | None = Field(default=None, description="form, json or header")
    load_max_users: int | None = Field(default=None, ge=1, le=200)
    load_seconds: int | None = Field(default=None, ge=10, le=120)
    scope_include: str | None = Field(default=None, description="Path globs to scan, one per line")
    scope_exclude: str | None = Field(default=None, description="Path globs to skip, one per line")
    repo_include: str | None = Field(default=None, description="Repo path globs to scan")
    repo_exclude: str | None = Field(default=None, description="Repo path globs to skip")
    github_issues: bool | None = Field(
        default=None,
        description="Open GitHub issues in the linked repo for new findings (private repos only)",
    )
    github_issues_min_severity: Literal["critical", "medium"] | None = Field(
        default=None, description="Lowest severity that gets a GitHub issue"
    )
    issue_tracker: Literal["github", "linear", "jira", "plane", "asana"] | None = Field(
        default=None,
        description="Where this app's issues go; github_issues turns it on or off for any of them",
    )
    issues_repo: str | None = Field(
        default=None,
        max_length=300,
        description='The GitHub repo issues are opened in, "owner/name"; empty: the linked repo',
    )
    pr_review: bool | None = Field(
        default=None,
        description="Review each pull request's change and report on it (private repos only)",
    )
    pr_review_fail_on: Literal["critical", "medium"] | None = Field(
        default=None, description="Lowest severity that fails the pull request's check"
    )
    preview_patterns: list[str] | None = Field(
        default=None,
        description="Host patterns previews may use without approval, e.g. myapp-*.vercel.app",
    )
    preview_days: int | None = Field(
        default=None, ge=1, le=30, description="Days a new preview lives"
    )
    custom_header_name: str | None = Field(
        default=None,
        max_length=128,
        description="A request header sent only to the app's own origin; empty clears it",
    )
    custom_header_value: str | None = Field(
        default=None, max_length=4096, description="Write-only; kept when left out"
    )
    consent_reject_selector: str | None = Field(
        default=None,
        max_length=300,
        description="CSS selector of the consent banner's reject button; empty clears it",
    )
    consent_accept_selector: str | None = Field(
        default=None,
        max_length=300,
        description="CSS selector of the consent banner's accept button; empty clears it",
    )
    drift_checks: bool | None = Field(
        default=None,
        description="The hourly look for changes to DNS, certificate, headers and scripts",
    )
    alerts_mute: Literal["off", "forever", "until"] | None = Field(
        default=None,
        description="Mute this app's alerts: off, until turned off (forever) or until "
        "alerts_muted_until",
    )
    alerts_muted_until: datetime | None = Field(
        default=None, description='When the mute ends; with alerts_mute "until"'
    )
    alerts_mute_down: bool | None = Field(
        default=None, description="Mute App down and back up too (off: they still alert)"
    )


class AppPageOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    url: str
    label: str


class DiscoveredPage(BaseModel):
    path: str
    source: str = Field(description='"sitemap" or "links" (linked from the home page)')


class DiscoverOut(BaseModel):
    """Paths found from the app's robots.txt + sitemap and the home page's links, for the page
    picker. `paths` is the same list as plain strings."""

    paths: list[str] = []
    pages: list[DiscoveredPage] = []


class SpeedPageOption(BaseModel):
    url: str
    label: str = ""
    source: str = Field(
        description='"saved" (App settings), "home", "sitemap" or "links" (linked from the home '
        "page)"
    )
    legal: bool = Field(description="A privacy, terms, cookie or imprint page: unticked at first")


class SpeedPagesOut(BaseModel):
    """The pages the New scan pop-up offers for the speed test: saved pages first, then found
    ones, inside the scan scope, at most `max`; `total` is how many there were before the cap."""

    pages: list[SpeedPageOption] = []
    total: int = 0
    max: int = 20
    out_of_scope: int = 0


class SeverityCounts(BaseModel):
    critical: int = 0
    medium: int = 0
    info: int = 0


class AppOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    project_id: int
    # None for a repo-only app (a GitHub repo, no website): only the code scan runs on it.
    url: str | None
    host: str | None
    status: str
    added_via: str
    # A preview's parent and expiry (None for other apps), and who made it.
    parent_id: int | None = None
    expires_at: datetime | None = None
    created_by: int | None = None
    preview_patterns: list[str] = []
    preview_days: int = 7
    allowed_ports: list[int]
    dkim_selectors: list[str]
    schedule_hours: int
    # Minutes between uptime checks; None: the default for its host (Monitoring, Schedules).
    uptime_minutes: int | None = None
    # The hourly look for changes to DNS, certificate, headers and scripts.
    drift_checks: bool = True
    repo: str | None = None
    # Where the repo lives (github, gitlab or bitbucket) and its page there.
    repo_host: str = "github"
    repo_url: str | None = None
    repo_branch: str | None = None
    # The kind of the newest uploaded file (repo_zip, apk or ipa); None when nothing was uploaded.
    upload_kind: str | None = None
    openapi_path: str | None = None
    graphql_url: str | None = None
    test_login_url: str | None = None
    test_login_user: str | None = None
    test_login_type: str = "form"
    test_login_set: bool = False  # whether a password is stored (never the password itself)
    # The custom request header's name, and whether a value is stored (never the value).
    custom_header_name: str | None = None
    custom_header_set: bool = False
    # The consent banner's buttons, when the consent check needs telling where they are.
    consent_reject_selector: str | None = None
    consent_accept_selector: str | None = None
    load_max_users: int = 100
    load_seconds: int = 60
    scope_include: str = ""
    scope_exclude: str = ""
    repo_include: str = ""
    repo_exclude: str = ""
    issue_tracker: str = "github"
    github_issues: bool = False
    # The GitHub repo issues go to when it isn't the linked repo; None: the linked repo.
    issues_repo: str | None = None
    github_issues_min_severity: str = "critical"
    # Why the GitHub issues sync stopped by itself (the repo turned public); empty while it runs.
    github_issues_paused: str = ""
    # The newest sync: at, opened, closed, reopened, waiting, error, paused.
    github_issues_last: dict[str, Any] | None = None
    pr_review: bool = False
    pr_review_fail_on: str = "critical"
    # Why pull request reviews stopped by themselves (the repo turned public); empty while on.
    pr_review_paused: str = ""
    # The newest review: at, number, verdict, error (what the token couldn't write, or why the
    # review couldn't run).
    pr_review_last: dict[str, Any] | None = None
    # Alerts mute: the saved setting, and whether it is on right now (a passed time is off).
    alerts_muted: bool = False
    alerts_muted_until: datetime | None = None
    alerts_mute_down: bool = False
    alerts_mute_active: bool = False
    created_at: datetime
    last_scan_at: datetime | None
    pages: list[AppPageOut] = []
    open_issues: SeverityCounts = SeverityCounts()


class DuplicateOut(AppOut):
    """The new app, and the settings a member's copy left out (admins only; empty for an
    admin's copy)."""

    not_copied: list[str] = []


AddressChangeOut.model_rebuild()
