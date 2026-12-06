"""Tables for the apps you watch and their key pages.

Uses: app.db, app.models.projects. Used by: app.routes.apps, worker jobs, app.services (scans,
github_issues, change_reviews).
An app's status is "active", "pending" (added over MCP, waits for approval), "paused" or
"archived" (app.services.archive: keeps its history, everything else stops; archived_from is the
status it returns to). A trashed app has deleted_at set (app.services.trash); deleted_with names
the project or app whose deletion took it along ("project:3", "app:7").
A preview is a short-lived child of an app (parent_id) for a staging or PR preview address: it
expires (expires_at), is deleted with its parent, and its host matched one of the parent's
preview_patterns (core.preview_patterns) unless an admin made it or approved it.
A repo-only app has a repo and no url or host (app.services.app_kind). An app made from an
uploaded file (a repo zip or a mobile build) has no url, host or repo; upload_kind names the file.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text, false, true
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base, utcnow
from core.repo_scope import DEFAULT_REPO_EXCLUDE


class App(Base):
    __tablename__ = "apps"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255))
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="RESTRICT"), index=True
    )
    # Normalised origin, e.g. https://example.com (no path). None for a repo-only app (a GitHub
    # repo and no website, app.services.app_kind): only the code scan runs on it.
    url: Mapped[str | None] = mapped_column(String(2048), unique=True, nullable=True)
    host: Mapped[str | None] = mapped_column(String(255), index=True, nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="active")
    archived_from: Mapped[str | None] = mapped_column(String(16), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deleted_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    deleted_with: Mapped[str | None] = mapped_column(String(24), nullable=True)
    # A preview's parent app (None for every other app) and when the preview is deleted.
    parent_id: Mapped[int | None] = mapped_column(
        ForeignKey("apps.id", ondelete="CASCADE"), nullable=True, index=True
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Who made the preview (they may keep it longer, like an admin); None for other apps.
    created_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    # On a parent: host patterns a preview may use without approval (set by an admin in the
    # dashboard, never over MCP), and how many days a new preview lives.
    preview_patterns: Mapped[list[str]] = mapped_column(JSON, default=list, server_default="[]")
    preview_days: Mapped[int] = mapped_column(Integer, default=7, server_default="7")
    added_via: Mapped[str] = mapped_column(String(16), default="dashboard")
    # Who approved a pending app and how (app.services.app_state): "dashboard" (an admin, also
    # when they confirmed an approval made over MCP) or "mcp" (a danger-zone token, named by
    # approved_token_id; it stays out of reach of attack-style checks over MCP until an admin
    # confirms it). None: never approved (added in the dashboard, or a preview that matched a
    # pattern).
    approved_via: Mapped[str | None] = mapped_column(String(16), nullable=True)
    approved_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    approved_token_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Extra ports the SSRF guard allows for this app (80 and 443 are always allowed).
    allowed_ports: Mapped[list[int]] = mapped_column(JSON, default=list)
    dkim_selectors: Mapped[list[str]] = mapped_column(JSON, default=list)
    # Hours between scheduled full scans: 24 daily, 168 weekly, 720 monthly, 0 off.
    schedule_hours: Mapped[int] = mapped_column(Integer, default=168)
    # Minutes between Gatus checks; None: the default for its host (core.uptime).
    uptime_minutes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # The hourly look for changes to DNS, certificate, headers and scripts (worker.jobs.drift).
    drift_checks: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    # Optional repo for code scans ("owner/name"; on GitLab "group/subgroup/project") and the
    # host it lives on (core.repo_hosts: github, gitlab or bitbucket), its branch (empty: the
    # default branch), the last commit scanned, so new commits trigger a re-scan, and the last
    # commit a scan was started for, so a failed or cancelled one isn't started again on each poll.
    repo: Mapped[str | None] = mapped_column(String(201), nullable=True)
    repo_host: Mapped[str] = mapped_column(String(16), default="github", server_default="github")
    repo_branch: Mapped[str | None] = mapped_column(String(255), nullable=True)
    repo_last_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    repo_tried_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # The kind of the newest file uploaded for this app (core.uploads.KINDS), None when nothing
    # was. A file is read once and deleted, so a scan of it starts only when one is uploaded
    # (app.services.uploads). Whether the app has code from a repo zip is not read from this
    # (a mobile build uploaded later changes it): app.services.app_kind.has_zip_code.
    upload_kind: Mapped[str | None] = mapped_column(String(16), nullable=True)
    # The nuclei-templates release whose new templates last ran on this app
    # (worker.jobs.nuclei_release).
    nuclei_new_release: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Open issues for new findings at or above a severity (app.services.github_issues), in the
    # tracker picked here: the (private) GitHub repo, Linear or Jira. The github_issues_* columns
    # hold the setting for whichever it is. Paused holds why the sync stopped by itself (the repo
    # turned public), empty while it runs; last is the newest sync's counts or error.
    issue_tracker: Mapped[str] = mapped_column(
        String(16), default="github", server_default="github"
    )
    github_issues: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    # The GitHub repo the issues are opened in ("owner/name"); None: the app's linked GitHub repo.
    issues_repo: Mapped[str | None] = mapped_column(String(201), nullable=True)
    github_issues_min_severity: Mapped[str] = mapped_column(String(16), default="critical")
    github_issues_paused: Mapped[str] = mapped_column(Text, default="", server_default="")
    github_issues_last: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    # Review each pull request's change and say so on it (app.services.change_reviews): the
    # switch, the lowest severity that fails the check, why it stopped by itself (the repo turned
    # public) and the newest review's outcome, with what the token couldn't write.
    pr_review: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    pr_review_fail_on: Mapped[str] = mapped_column(
        String(16), default="critical", server_default="critical"
    )
    pr_review_paused: Mapped[str] = mapped_column(Text, default="", server_default="")
    pr_review_last: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    # Where the OpenAPI/Swagger file lives (a path in the repo, or a URL), so ZAP can test the API.
    openapi_path: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    # The GraphQL endpoint on the app's own host, so ZAP's active scan can import its schema.
    graphql_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    # Test account for scans behind a login (ZAP full scan). Password encrypted at rest.
    test_login_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    test_login_user: Mapped[str | None] = mapped_column(String(255), nullable=True)
    test_login_pass_enc: Mapped[str | None] = mapped_column(String(512), nullable=True)
    test_login_type: Mapped[str] = mapped_column(String(8), default="form")  # form/json/header
    # A custom request header for the app's own origin (core.request_header), e.g. Vercel's
    # protection bypass for a protected preview. The value is encrypted and never shown.
    custom_header_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    custom_header_value_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    # CSS selectors of the consent banner's reject and accept buttons, for a banner the page
    # visit's consent check doesn't find by itself. Only these buttons are ever clicked.
    consent_reject_selector: Mapped[str | None] = mapped_column(String(300), nullable=True)
    consent_accept_selector: Mapped[str | None] = mapped_column(String(300), nullable=True)
    # Alerts muted for this app (app.services.alert_mute): until turned off (until None) or
    # until a time; App down and back up stay on unless alerts_mute_down.
    alerts_muted: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    alerts_muted_until: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    alerts_mute_down: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    # Load test caps (Locust), small by default for the shared 4 GB server.
    load_max_users: Mapped[int] = mapped_column(Integer, default=100)
    load_seconds: Mapped[int] = mapped_column(Integer, default=60)
    # Scan scope: include/exclude path globs, one per line. Empty include = the whole app.
    scope_include: Mapped[str] = mapped_column(Text, default="")
    scope_exclude: Mapped[str] = mapped_column(Text, default="")
    # Repo scope for code scans: gitignore-like path globs. The repo's .secflashignore adds to
    # the excludes at scan time.
    repo_include: Mapped[str] = mapped_column(Text, default="")
    repo_exclude: Mapped[str] = mapped_column(Text, default=DEFAULT_REPO_EXCLUDE)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_scan_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Area scores after the last finished scan, so the next one can alert on a drop.
    score_snapshot: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    pages: Mapped[list["AppPage"]] = relationship(
        back_populates="app", cascade="all, delete-orphan", order_by="AppPage.id"
    )


class AppPage(Base):
    __tablename__ = "app_pages"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    app_id: Mapped[int] = mapped_column(ForeignKey("apps.id", ondelete="CASCADE"), index=True)
    url: Mapped[str] = mapped_column(String(2048))
    label: Mapped[str] = mapped_column(String(255), default="")

    app: Mapped[App] = relationship(back_populates="pages")
