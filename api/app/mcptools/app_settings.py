"""MCP tool update_app_settings: an app's scan schedule, scope globs, GitHub issues, alerts mute and
address, or a server's audit schedule (admins' tokens only). A new address puts the app back to
pending until an admin approves it in the dashboard. Changes are capped or
logged in Activity as actor "mcp".
Uses: app.mcptools (common, apps.scope_out), app.services, core. Used by: app.mcp_server.
"""

from datetime import datetime
from typing import Annotated, Any, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field
from sqlalchemy.orm import Session

from app.mcptools.apps import scope_out
from app.mcptools.common import WRITE, caller, hourly_limit, run_db
from app.mcptools.common import get_app as find_app
from app.models import App, Server
from app.services import alert_mute
from app.services import github_issues as github_issues_svc
from app.services.app_address import AddressRefused, change_address
from app.services.events import log_event
from app.services.github import GitHubError
from app.services.mcp_tokens import ADDS_PER_HOUR
from core.repo_scope import parse_repo_patterns
from core.schedules import PRESETS, schedule_name
from core.scope import parse_patterns

Every = Literal["off", "daily", "weekly", "monthly"]
MAX_PATTERNS = 100
Globs = Annotated[list[str] | None, Field(description="Replaces this list; [] clears it.")]


def register(mcp: MCPServer) -> None:
    @mcp.tool(
        title="Update app settings",
        description="Change an app's scan schedule and/or scan scope, or a server's audit "
        "schedule. Give app_id or server_id. schedule: off, daily, weekly or monthly (a "
        "scheduled app scan is the full scan of look-only checks; it waits until a person "
        "started the first scan). Scope lists replace what is there; leave one out to keep it. "
        "website_* are URL path globs (e.g. /admin/*), repo_* repo file globs (e.g. "
        "node_modules, *.min.js); an empty include means everything, and exclude always wins. "
        "Issues on paths taken out of scope stay as they are. Key pages are picked by the "
        "owner in SecFlash. github_issues turns on or off opening GitHub issues in the app's "
        "linked repo for new findings at or above github_issues_min_severity (critical or "
        "medium); it only turns on for a private repo. url moves the app to a new address (the "
        "SSRF guard checks it like add_app; its pages and issues move along): the app then "
        "waits as pending until the owner approves the new address in SecFlash, and nothing "
        f"scans it meanwhile. At most {ADDS_PER_HOUR} address changes an hour per token. "
        "mute_alerts mutes the app's alerts (off, forever, or until mute_until, an ISO time): "
        "they still show in get_alerts but no channel gets them; App down still alerts unless "
        "mute_app_down is true.",
        annotations=WRITE,
    )
    async def update_app_settings(
        app_id: Annotated[int | None, Field(description="The app to change.")] = None,
        server_id: Annotated[
            int | None, Field(description="A server instead (schedule only), from get_servers.")
        ] = None,
        schedule: Annotated[Every | None, Field(description="How often to re-scan.")] = None,
        website_include: Globs = None,
        website_exclude: Globs = None,
        repo_include: Globs = None,
        repo_exclude: Globs = None,
        github_issues: Annotated[
            bool | None,
            Field(description="Open GitHub issues for new findings (private repos only)."),
        ] = None,
        github_issues_min_severity: Annotated[
            Literal["critical", "medium"] | None,
            Field(description="Lowest severity that gets a GitHub issue."),
        ] = None,
        url: Annotated[
            str | None,
            Field(description="A new address for the app; it goes back to pending for approval."),
        ] = None,
        mute_alerts: Annotated[
            Literal["off", "forever", "until"] | None,
            Field(description="Mute the app's alerts: off, forever, or until mute_until."),
        ] = None,
        mute_until: Annotated[
            datetime | None,
            Field(description='When the mute ends (ISO 8601), with mute_alerts "until".'),
        ] = None,
        mute_app_down: Annotated[
            bool | None,
            Field(description="Mute App down and back up too (default: they still alert)."),
        ] = None,
    ) -> dict[str, Any]:
        token_id, name = caller()
        if (app_id is None) == (server_id is None):
            raise ToolError("Give exactly one of app_id or server_id.")
        changing_gh = github_issues is not None or github_issues_min_severity is not None
        globs = {
            "website_include": website_include,
            "website_exclude": website_exclude,
            "repo_include": repo_include,
            "repo_exclude": repo_exclude,
        }
        changing_scope = any(v is not None for v in globs.values())
        changing_url = url is not None
        changing_mute = mute_alerts is not None
        if not changing_mute and (mute_until is not None or mute_app_down is not None):
            raise ToolError("Give mute_alerts (off, forever or until) with the mute settings.")
        if server_id is not None and (
            changing_scope or changing_gh or changing_url or changing_mute
        ):
            raise ToolError(
                "Scan scope, GitHub issues, the alerts mute and the address are per app; a server "
                "only has a schedule."
            )
        if (
            schedule is None
            and not changing_scope
            and not changing_gh
            and not changing_url
            and not changing_mute
        ):
            raise ToolError(
                "Give schedule, a scope list, a GitHub issues setting, mute_alerts and/or url to "
                "change."
            )

        def q(db: Session) -> dict[str, Any]:
            if server_id is not None:
                server = db.get(Server, server_id)
                if server is None:
                    raise ToolError(f"No server with id {server_id}. Use get_servers.")
                assert schedule is not None  # checked above: a server only has a schedule
                server.schedule_hours = PRESETS[schedule]
                _log_schedule(db, server.name, schedule, None, token_id, name)
                return {
                    "server_id": server.id,
                    "schedule": schedule,
                    "schedule_hours": server.schedule_hours,
                }
            app = find_app(db, app_id or 0)
            moved: dict[str, Any] | None = None
            if url is not None:
                # First, so a refused address changes nothing else either.
                hourly_limit(db, token_id, "settings_changed", ADDS_PER_HOUR, "changed settings")
                try:
                    moved = change_address(
                        db,
                        app,
                        url,
                        via="mcp",
                        by=f" over MCP ({name})",
                        data={"token_id": token_id},
                    ).as_dict()
                except AddressRefused as exc:
                    raise ToolError(f"Can't move the app: {exc}.") from exc
            if schedule is not None:
                app.schedule_hours = PRESETS[schedule]
                _log_schedule(db, app.name, schedule, app.id, token_id, name)
            if changing_scope:
                _set_scope(app, globs)
                scope = scope_out(app)
                log_event(
                    db,
                    "scope_changed",
                    f"{app.name}: scan scope changed over MCP ({name})",
                    app_id=app.id,
                    actor="mcp",
                    data={"token_id": token_id, "website": scope["website"], "repo": scope["repo"]},
                )
            if mute_alerts is not None:
                try:
                    alert_mute.apply(
                        db,
                        app,
                        mute_alerts,
                        mute_until,
                        mute_app_down,
                        actor="mcp",
                        by=f" over MCP ({name})",
                        data={"token_id": token_id},
                    )
                except alert_mute.MuteInvalid as exc:
                    raise ToolError(f"Can't set the mute: {exc}.") from exc
            if changing_gh:
                try:
                    github_issues_svc.apply_settings(
                        db, app, github_issues, github_issues_min_severity, actor="mcp"
                    )
                except GitHubError as exc:
                    raise ToolError(str(exc)) from exc
            out: dict[str, Any] = {
                "app_id": app.id,
                "status": app.status,
                "schedule": schedule_name(app.schedule_hours),
                "schedule_hours": app.schedule_hours,
                "scope": scope_out(app),
                "github_issues": github_issues_svc.settings_out(app),
                "alerts_mute": alert_mute.mute_out(app),
            }
            if moved is not None:
                out["address"] = {
                    **moved,
                    "note": "The app waits as pending until the owner approves the new address "
                    "in SecFlash.",
                }
            return out

        return await run_db(q)


def _log_schedule(
    db: Session, what: str, every: str, app_id: int | None, token_id: int, name: str
) -> None:
    log_event(
        db,
        "schedule_changed",
        f"Schedule of {what} set to {every} over MCP ({name})",
        app_id=app_id,
        actor="mcp",
        data={"token_id": token_id, "hours": PRESETS[every]},
    )


def _set_scope(app: App, globs: dict[str, list[str] | None]) -> None:
    def web(v: list[str]) -> str:
        return "\n".join(parse_patterns("\n".join(v))[:MAX_PATTERNS])

    def repo(v: list[str]) -> str:
        return "\n".join(parse_repo_patterns("\n".join(v))[:MAX_PATTERNS])

    if globs["website_include"] is not None:
        app.scope_include = web(globs["website_include"])
    if globs["website_exclude"] is not None:
        app.scope_exclude = web(globs["website_exclude"])
    if globs["repo_include"] is not None:
        app.repo_include = repo(globs["repo_include"])
    if globs["repo_exclude"] is not None:
        app.repo_exclude = repo(globs["repo_exclude"])
