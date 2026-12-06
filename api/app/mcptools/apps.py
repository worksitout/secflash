"""MCP tools for apps: get_apps (projects, apps and heartbeats), get_app (one app, by sections:
scores, uptime, speed, scan scope, RE exposure plan, trends, plus the repo's SBOM counts, its
GitHub issues setting, whether its alerts are muted, what its repo uses and its GitHub repo
settings) and add_app (an address, or a repo for a repo-only app with url null; waits as pending
until the owner approves it, capped, logged in Activity as actor "mcp"). update_app_settings is
in app.mcptools.app_settings.
Uses: app.mcptools.common, app.models, app.services, core. Used by: app.mcp_server, app_settings.
"""

from typing import Annotated, Any, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import INCLUDE_ARCHIVED
from app.mcptools.common import READ, WRITE, caller, hourly_limit, run_db
from app.mcptools.common import get_app as find_app
from app.models import App, AppPage, Project, SpeedRun
from app.services import alert_mute, limits, re_exposure, sbom
from app.services import github_issues as github_issues_svc
from app.services import heartbeats as heartbeats_svc
from app.services.app_kind import code_source
from app.services.app_lookup import find_app as find_existing
from app.services.app_lookup import taken
from app.services.check_results import latest_result
from app.services.events import log_event
from app.services.github import REPO_RE
from app.services.mcp_tokens import ADDS_PER_HOUR
from app.services.projects import default_project
from app.services.repo_scan import app_repo_scan
from app.services.repo_settings import app_repo_settings
from app.services.summary import app_summary
from app.services.trends import trends_brief
from core.repo_scope import IGNORE_FILE, parse_repo_patterns
from core.schedules import schedule_name
from core.scope import parse_patterns
from core.targets import TargetBlocked, check_url, normalize_app_url

Section = Literal[
    "scores", "uptime", "speed", "scope", "re_plan", "trends", "repo_scan", "repo_settings"
]
DEFAULT_SECTIONS: list[Section] = ["scores", "uptime"]


def _app_brief(a: App) -> dict[str, Any]:
    out = {
        "id": a.id,
        "name": a.name,
        "url": a.url,
        "status": a.status,
        "project_id": a.project_id,
        "repo": a.repo,
        "schedule": schedule_name(a.schedule_hours),
        "last_scan_at": a.last_scan_at.isoformat() if a.last_scan_at else None,
    }
    if a.parent_id is not None:
        out["parent_id"] = a.parent_id
        out["expires_at"] = a.expires_at.isoformat() if a.expires_at else None
    elif a.preview_patterns:
        out["preview_patterns"] = list(a.preview_patterns)
    return out


def _add_repo_only(
    db: Session, repo: str, name: str, project_id: int | None, token_id: int, token_name: str
) -> dict[str, Any]:
    """A repo-only app added over MCP: pending until the owner approves it."""
    if (found := find_existing(db, repo=repo)) is not None:
        raise ToolError(str(taken(found, "An app for this repo is already added.")))
    if project_id is not None and db.get(Project, project_id) is None:
        raise ToolError(f"No project with id {project_id}. Use get_apps.")
    app = App(
        project_id=project_id or default_project(db).id,
        name=name.strip() or repo.split("/", 1)[1],
        url=None,
        host=None,
        repo=repo,
        status="pending",
        added_via="mcp",
    )
    db.add(app)
    db.flush()
    log_event(
        db,
        "app_added",
        f"{app.name} (repo only: {repo}) added over MCP ({token_name}); waits for approval",
        app_id=app.id,
        actor="mcp",
        data={"token_id": token_id},
    )
    return {"app_id": app.id, "status": app.status, "note": "Waits for the owner's approval."}


def scope_out(app: App) -> dict[str, Any]:
    return {
        "key_pages": [p.url for p in app.pages],
        "website": {
            "include": parse_patterns(app.scope_include),
            "exclude": parse_patterns(app.scope_exclude),
        },
        "repo": {
            "repo": app.repo,
            # Where it lives: github, gitlab or bitbucket.
            "host": (app.repo_host or "github") if app.repo else None,
            "include": parse_repo_patterns(app.repo_include),
            "exclude": parse_repo_patterns(app.repo_exclude),
            "note": f"A {IGNORE_FILE} file at the repo root adds to the excludes at scan time.",
        },
    }


def _speed(db: Session, app: App) -> dict[str, Any]:
    last = latest_result(db, app.id, "speed")
    data = last.data if last else {}
    # The saved pages, then any other page the newest speed test measured.
    tested = [str(p.get("url")) for p in data.get("pages") or [] if p.get("url")]
    pages = []
    for page in dict.fromkeys([p.url for p in app.pages] + tested):
        latest = db.scalar(
            select(SpeedRun)
            .where(SpeedRun.app_id == app.id, SpeedRun.page_url == page)
            .order_by(SpeedRun.at.desc())
            .limit(1)
        )
        pages.append(
            {
                "url": page,
                "latest": None
                if latest is None
                else {
                    "at": latest.at.isoformat(),
                    "score": latest.score,
                    "lcp_ms": latest.lcp_ms,
                    "fcp_ms": latest.fcp_ms,
                    "tbt_ms": latest.tbt_ms,
                    "cls": latest.cls,
                    "si_ms": latest.si_ms,
                    "total_bytes": latest.total_bytes,
                },
            }
        )
    return {
        "strategy": "mobile",
        "pages": pages,
        "crux": data.get("crux"),
        "skipped": data.get("skipped"),
        "checked_at": last.at.isoformat() if last else None,
    }


def _heartbeat_brief(h: dict[str, Any]) -> dict[str, Any]:
    keep = ("id", "name", "project_id", "app_id", "server_id", "every_minutes", "grace_minutes")
    out = {k: h[k] for k in keep}
    out["state"], out["reason"] = h["state"], h["reason"]
    for k in ("last_ping_at", "due_at"):
        out[k] = h[k].isoformat() if h[k] else None
    return out


def _re_plan(db: Session, app: App) -> dict[str, Any]:
    plan = re_exposure.build(db, app)
    if not plan["checked"]:
        return {
            "checked": False,
            "note": "No RE exposure check has run on this app yet. Start one with run_scan "
            "(checks: page_visit, re_probe).",
        }
    return plan


def register(mcp: MCPServer) -> None:
    @mcp.tool(
        title="Get apps",
        description="Projects (groups of apps) with how many apps each has, and the apps "
        "SecFlash watches, with their status, schedule and last scan. An app with url null is "
        "repo-only: a GitHub repo and no website, so only the code scan runs on it. An app with "
        "status "
        "'pending' was added over MCP and waits for the owner's approval. An app's previews "
        "(short-lived copies at a staging or PR preview address, with parent_id and expires_at) "
        "are listed under it; preview_patterns are the preview hosts the owner approved in "
        "advance (run_scan with preview_url). Archived apps (status 'archived': history kept, "
        "nothing runs) are left out unless include_archived is true; they can't be archived or "
        "restored over MCP. heartbeats: jobs with no web address (cron jobs, backups, workers) "
        "that ping SecFlash, each with its state (new: no ping yet, up, late, down, paused), why "
        "it is down (missed, failed, unfinished), last ping and when the next is due; read-only "
        "here, set up in SecFlash. Next: get_app.",
        annotations=READ,
    )
    async def get_apps(
        project_id: Annotated[
            int | None, Field(description="Only the apps in this project.")
        ] = None,
        include_archived: Annotated[
            bool, Field(description="Also list the archived apps (left out by default).")
        ] = False,
    ) -> dict[str, Any]:
        def q(db: Session) -> dict[str, Any]:
            if include_archived:
                db.info[INCLUDE_ARCHIVED] = True
            rows = db.execute(
                select(Project.id, Project.name, func.count(App.id))
                .outerjoin(App, (App.project_id == Project.id) & App.parent_id.is_(None))
                .group_by(Project.id)
                .order_by(Project.name)
            )
            stmt = select(App).order_by(App.name)
            if project_id is not None:
                stmt = stmt.where(App.project_id == project_id)
            every = list(db.scalars(stmt))
            previews: dict[int, list[dict[str, Any]]] = {}
            for a in every:
                if a.parent_id is not None:
                    previews.setdefault(a.parent_id, []).append(_app_brief(a))
            apps = []
            for a in every:
                if a.parent_id is None:
                    brief = _app_brief(a)
                    if a.id in previews:
                        brief["previews"] = previews[a.id]
                    apps.append(brief)
            beats = heartbeats_svc.overview(db, project_id)["heartbeats"]
            return {
                "projects": [{"id": i, "name": n, "app_count": c} for i, n, c in rows],
                "apps": apps,
                "heartbeats": [_heartbeat_brief(h) for h in beats],
            }

        return await run_db(q)

    @mcp.tool(
        title="Get app",
        description="One app: its basics, plus the sections asked for (default: scores and "
        "uptime). scores: score per area, open issue counts, days until the certificate "
        "expires, email verdict. uptime: the last 30 days, plus the heartbeats linked to the "
        "app (as in get_apps). speed: per key page the newest "
        "PageSpeed Insights lab result (score 0-100, LCP, FCP, TBT, CLS, page weight) and "
        "real-user CrUX data when Google has it. scope: the scanned pages and the include/"
        "exclude globs for the website and repo. re_plan: the RE exposure score (100 = nothing "
        "worth stealing), what the app's JavaScript gives away, and the fix plan ordered by "
        "impact, each step with a fix prompt. trends: the last 30 days in brief, the latest score "
        "per group and its change, open issues now against the start, the median days to fix "
        "an issue, the oldest open critical issue and the uptime percent. repo_scan: what the "
        "newest code scan found in the repo: uses (services, with whether SecFlash has each one "
        "connected) and could_add (suggestions, not issues: the repo can't prove a thing is "
        "missing). Reading it starts nothing. repo_settings: what the newest GitHub check read "
        "about the repo's own settings (default branch protection, Dependabot alerts and security "
        "updates, secret scanning, push protection, code scanning), each part on, off, "
        "unavailable (a private repo whose GitHub plan doesn't include it: not a finding and "
        "not clean) or needs_permission (the token lacks a read permission), with the findings "
        "for what is off. With a repo linked, "
        "sbom: how many packages and licences the newest code scan's SBOM lists (the file "
        "itself downloads in the dashboard). github_issues says whether new findings open "
        "GitHub issues in the app's repo (and the newest sync); get_issues gives each one's "
        "github_issue_url. alerts_mute says whether the app's alerts are muted (they still show in "
        "get_alerts, but no channel gets them), until when, and whether App down is muted too.",
        annotations=READ,
    )
    async def get_app(
        app_id: Annotated[int, Field(description="The app, from get_apps.")],
        sections: Annotated[
            list[Section] | None,
            Field(description="Which sections to include. Default: scores and uptime."),
        ] = None,
    ) -> dict[str, Any]:
        want = list(dict.fromkeys(sections or DEFAULT_SECTIONS))

        def q(db: Session) -> dict[str, Any]:
            app = find_app(db, app_id)
            out = _app_brief(app)
            if code_source(db, app):  # a linked repo or an uploaded repo zip
                out["sbom"] = sbom.info(db, app) or {
                    "note": "No SBOM yet: the next code scan makes one (run_scan, check code_scan)."
                }
            out["github_issues"] = github_issues_svc.settings_out(app)
            # Only whether it is set: the header's value never leaves SecFlash.
            out["custom_request_header"] = "set" if app.custom_header_value_enc else "not set"
            out["alerts_mute"] = alert_mute.mute_out(app)
            if "scores" in want or "uptime" in want:
                s = app_summary(db, app)
                if "scores" in want:
                    out["scores"] = s["scores"]
                    # What each score rests on, and the page visit's firewall block, if any.
                    out["score_basis"] = s["score_basis"]
                    out["visit_block"] = s["visit_block"]
                    out["open_issues"] = s["open_issues"]
                    out["ssl_days_left"] = s["ssl_days_left"]
                    out["email_verdict"] = s["email_verdict"]
                if "uptime" in want:
                    out["uptime"] = {k: v for k, v in s["uptime"].items() if k != "days"}
                    beats = heartbeats_svc.overview(db, app_id=app.id)["heartbeats"]
                    if beats:
                        out["heartbeats"] = [_heartbeat_brief(h) for h in beats]
            if "speed" in want:
                out["speed"] = _speed(db, app)
            if "trends" in want:
                out["trends"] = trends_brief(db, app)
            if "scope" in want:
                out["scope"] = scope_out(app)
            if "re_plan" in want:
                out["re_plan"] = _re_plan(db, app)
            if "repo_scan" in want:
                out["repo_scan"] = app_repo_scan(db, app)
            if "repo_settings" in want:
                out["repo_settings"] = app_repo_settings(db, app)
            return out

        return await run_db(q)

    @mcp.tool(
        title="Add app",
        description="Add an app by its address, or by its GitHub repo alone (repo, no url) for "
        "a repo-only app: code without a website, so only the code scan runs on it. It waits as "
        "pending: nothing scans it until the owner approves it in SecFlash. At most "
        f"{ADDS_PER_HOUR} an hour per token.",
        annotations=WRITE,
    )
    async def add_app(
        url: Annotated[
            str, Field(description="The app's address, e.g. https://shop.example; empty: repo")
        ] = "",
        name: Annotated[
            str, Field(description="A name; default: the host name, or the repo's name.")
        ] = "",
        project_id: Annotated[
            int | None, Field(description="The project to put it in; default: the first one.")
        ] = None,
        repo: Annotated[
            str,
            Field(description='A GitHub repo "owner/name": with no url, the app is repo-only.'),
        ] = "",
    ) -> dict[str, Any]:
        token_id, token_name = caller()
        repo_name = repo.strip().removeprefix("https://github.com/").strip("/")
        if url.strip() and repo_name:
            raise ToolError("Give url or repo, not both. Link a repo to a website app in SecFlash.")
        if not url.strip() and not repo_name:
            raise ToolError("Give the app's url, or a repo for a repo-only app.")
        if repo_name and not REPO_RE.match(repo_name):
            raise ToolError("Write the repo as owner/name, for example acme/webshop.")

        def q(db: Session) -> dict[str, Any]:
            hourly_limit(db, token_id, "app_added", ADDS_PER_HOUR, "added apps")
            try:
                limits.check_app(db)
            except limits.LimitReached as exc:
                raise ToolError(str(exc)) from exc
            if repo_name:
                return _add_repo_only(db, repo_name, name, project_id, token_id, token_name)
            try:
                origin, host, port = normalize_app_url(url)
                check_url(origin, [port] if port else [])
            except TargetBlocked as exc:
                raise ToolError(f"Can't add this app: {exc}.") from exc
            if (found := find_existing(db, url=origin)) is not None:
                raise ToolError(str(taken(found, "This app is already added.")))
            if project_id is not None and db.get(Project, project_id) is None:
                raise ToolError(f"No project with id {project_id}. Use get_apps.")
            app = App(
                project_id=project_id or default_project(db).id,
                name=name.strip() or host,
                url=origin,
                host=host,
                status="pending",
                added_via="mcp",
                allowed_ports=[port] if port else [],
            )
            app.pages.append(AppPage(url=origin + "/", label="Home"))
            db.add(app)
            db.flush()
            log_event(
                db,
                "app_added",
                f"{app.name} added over MCP ({token_name}); waits for approval",
                app_id=app.id,
                actor="mcp",
                data={"token_id": token_id},
            )
            return {
                "app_id": app.id,
                "status": app.status,
                "note": "Waits for the owner's approval.",
            }

        return await run_db(q)
