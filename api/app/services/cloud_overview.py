"""The Cloud page's one read: is where the app runs set up safely? Four groups, each with its
state, how many things to fix, when it was last read and its rows:
1. setup files in the repo (CI workflows, hosting config, infrastructure files) and
2. containers (Dockerfile and compose issues, base images with their packages), both from each
   app's newest code scan: its open issues and what the scan kept in its result;
3. account settings, summed from the hosting accounts' rows (app.routes.cloud builds them);
4. servers, a short summary of each one's newest audit and its protections.
With a project the repo groups cover that project's apps; accounts and servers belong to the
whole install. Nothing is worked out twice: accounts and servers come in as their own services
made them, and this only counts.

Uses: app.models, app.schemas.findings, app.services (assignment, check_results, expected_items,
github_issues, protections), core.codes.cloud_setup, core.findings.
Used by: app.routes.cloud.
"""

import re
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, Finding, Server, ServerAudit
from app.schemas.findings import FindingOut, GithubIssueLink, TrackerIssueLink
from app.services import protections
from app.services.assignment import names as people_names
from app.services.check_results import latest_result
from app.services.cloud_kinds import kind_rows
from app.services.expected_items import server_scope, split
from app.services.github_issues import links as github_links
from app.services.github_issues import tracker_links
from core.codes.cloud_setup import COMPOSE, CONTAINER, HOSTING, IMAGE
from core.findings import SEVERITY_RANK

SOURCE = "code_scan"
TO_FIX = ("critical", "medium")
ISSUES, CLEAR, NOT_CHECKED, NOTHING = "issues", "clear", "not_checked", "nothing"
WORKFLOW, CONFIG = "code.workflow.", "code.config."
_DOCKERFILE_RULE = re.compile(r"^code\.config\.DS-?\d")
PARTS = (("workflows", "CI workflows"), ("hosting", "Hosting config"))
INFRASTRUCTURE = ("infrastructure", "Infrastructure files")
NOTHING_TEXT = {
    "workflows": "No workflow files in the repo.",
    "hosting": "No vercel.json, netlify.toml, wrangler.toml, fly.toml or render.yaml in the repo.",
    "infrastructure": "Nothing found in Terraform, CloudFormation, Helm or Kubernetes files.",
    "containers": "No Dockerfile or compose file in the repo.",
    "setup_files": "No app has a repo connected.",
    "accounts": "No hosting account connected.",
    "servers": "No server added.",
}
_RANK = {str(k): v for k, v in SEVERITY_RANK.items()}
NOT_READ_YET = "no code scan has read its repo yet"
OLDER_SCAN = "its last code scan was before these checks; the next one reads them"


def _part_of(check_id: str) -> str | None:
    """Which part of the page an open code scan issue belongs to."""
    if check_id.startswith(WORKFLOW):
        return "workflows"
    if check_id.startswith(HOSTING):
        return "hosting"
    if check_id.startswith((CONTAINER, COMPOSE, IMAGE)) or _DOCKERFILE_RULE.match(check_id):
        return "containers"
    return "infrastructure" if check_id.startswith(CONFIG) else None


def _merge(states: list[str]) -> str:
    """One state for several: something to fix wins, then couldn't check, then clear."""
    for state in (ISSUES, NOT_CHECKED, CLEAR):
        if state in states:
            return state
    return NOTHING


def _to_fix(rows: list[Finding]) -> int:
    return sum(f.severity in TO_FIX for f in rows)


def _state(checked: str, rows: list[Finding]) -> str:
    """Something to fix wins; else the part is what reading it said (clear, not checked, none)."""
    return ISSUES if _to_fix(rows) else checked


def _tool(status: str | None, tool: str) -> str:
    """Why a scanner's part couldn't be checked, from what the code scan noted about it."""
    if status == "not installed":
        return f"{tool} isn't installed in the worker"
    return f"{tool} didn't finish" if status else f"the last code scan didn't run {tool}"


def issue_rows(db: Session, found: list[Finding], names: dict[int, str]) -> list[FindingOut]:
    """Issues as every list shows them, worst first."""
    gh, tracked, people = github_links(db, found), tracker_links(db, found), people_names(db)
    out = []
    for f in sorted(found, key=lambda f: (-_RANK.get(f.severity, 0), f.id)):
        row = FindingOut.model_validate(f)
        row.app_name = names.get(f.app_id, "")
        row.assignee_name = people.get(f.assignee_id or 0, "")
        if f.id in gh:
            row.github_issue = GithubIssueLink(**gh[f.id])
        if f.id in tracked:
            row.tracker_issue = TrackerIssueLink(**tracked[f.id])
        out.append(row)
    return out


class _Repos:
    """What the newest code scans of the apps in view say, gathered once."""

    def __init__(self, db: Session, project_id: int | None) -> None:
        q = select(App).where(App.parent_id.is_(None)).order_by(App.name)
        if project_id is not None:
            q = q.where(App.project_id == project_id)
        self.apps = [a for a in db.scalars(q) if a.repo]
        self.names = {a.id: a.name for a in self.apps}
        self.data: dict[int, dict[str, Any]] = {}
        self.read_at: dict[int, datetime] = {}
        for app in self.apps:
            row = latest_result(db, app.id, SOURCE)
            if row is not None and (row.data or {}).get("repo") == app.repo:
                self.data[app.id] = row.data
                self.read_at[app.id] = row.at
        self.issues: dict[str, list[Finding]] = {}
        open_rows = db.scalars(
            select(Finding).where(
                Finding.app_id.in_(self.names),
                Finding.source == SOURCE,
                Finding.status == "open",
            )
        )
        for f in open_rows:
            part = _part_of(f.check_id)
            if part:
                self.issues.setdefault(part, []).append(f)

    def newest(self) -> datetime | None:
        return max(self.read_at.values(), default=None)

    def of(self, part: str, app_id: int) -> list[Finding]:
        return [f for f in self.issues.get(part, []) if f.app_id == app_id]


def _setup_part(db: Session, repos: _Repos, part: str, name: str) -> dict[str, Any]:
    states, unchecked, files = [], [], []
    for app in repos.apps:
        data = repos.data.get(app.id)
        if data is None:
            states.append(NOT_CHECKED)
            unchecked.append(f"{app.name}: {NOT_READ_YET}.")
            continue
        scanners = data.get("scanners") or {}
        checked = CLEAR
        if part == "workflows":
            status = scanners.get("zizmor")
            if status == "no workflow files":
                checked = NOTHING
            elif not str(status or "").startswith("ran"):
                checked = NOT_CHECKED
                unchecked.append(f"{app.name}: {_tool(status, 'zizmor')}.")
        elif part == "hosting":
            setup = data.get("setup")
            if setup is None:
                checked = NOT_CHECKED
                unchecked.append(f"{app.name}: {OLDER_SCAN}.")
            elif not setup.get("hosting"):
                checked = NOTHING
            else:
                files += [
                    {
                        "app_id": app.id,
                        "app_name": app.name,
                        **{k: h.get(k) for k in _FILE_KEYS},
                        "crons": h.get("crons") or [],  # an older scan's result has none
                    }
                    for h in setup["hosting"]
                ]
        else:
            status = scanners.get("trivy")
            if not str(status or "").startswith("ran"):
                checked = NOT_CHECKED
                unchecked.append(f"{app.name}: {_tool(status, 'Trivy')}.")
            elif not repos.of(part, app.id):
                checked = NOTHING  # Trivy doesn't say whether it saw such files, only what's wrong
        states.append(_state(checked, repos.of(part, app.id)))
    rows = repos.issues.get(part, [])
    state = _merge(states)
    return {
        "id": part,
        "name": name,
        "state": state,
        "to_fix": _to_fix(rows),
        "read_at": repos.newest(),
        "note": NOTHING_TEXT[part] if state == NOTHING else "",
        "unchecked": unchecked,
        "issues": issue_rows(db, rows, repos.names),
        "files": files,
    }


_FILE_KEYS = ("file", "host", "headers")
IMAGE_HOLES = IMAGE + "holes"


def setup_files(db: Session, repos: _Repos) -> dict[str, Any]:
    parts = [_setup_part(db, repos, part, name) for part, name in (*PARTS, INFRASTRUCTURE)]
    state = _merge([p["state"] for p in parts]) if repos.apps else NOTHING
    return {
        "state": state,
        "to_fix": sum(p["to_fix"] for p in parts),
        "read_at": repos.newest(),
        "note": NOTHING_TEXT["setup_files"] if not repos.apps else "",
        # An app that was never read says so once, not once per part.
        "unchecked": list(dict.fromkeys(u for p in parts for u in p["unchecked"])),
        "parts": parts,
    }


def _image_issue(rows: list[Finding], app_id: int, file: str) -> int | None:
    for f in rows:
        same = f.app_id == app_id and (f.evidence or {}).get("file") == file
        if same and f.check_id == IMAGE_HOLES:
            return f.id
    return None


def containers(db: Session, repos: _Repos) -> dict[str, Any]:
    rows = repos.issues.get("containers", [])
    states, unchecked, images, files = [], [], [], 0
    for app in repos.apps:
        data = repos.data.get(app.id)
        setup = (data or {}).get("setup")
        mine = repos.of("containers", app.id)
        if data is None or setup is None:
            states.append(_state(NOT_CHECKED, mine))
            unchecked.append(f"{app.name}: {NOT_READ_YET if data is None else OLDER_SCAN}.")
            continue
        count = len(setup.get("dockerfiles") or []) + len(setup.get("compose") or [])
        files += count
        states.append(_state(CLEAR if count or mine else NOTHING, mine))
        images += [
            {**image, "app_id": app.id, "app_name": app.name}
            | {"issue_id": _image_issue(mine, app.id, str(image.get("file", "")))}
            for image in setup.get("images") or []
        ]
    state = _merge(states) if repos.apps else NOTHING
    return {
        "state": state,
        "to_fix": _to_fix(rows),
        "read_at": repos.newest(),
        "note": NOTHING_TEXT["containers" if repos.apps else "setup_files"]
        if state == NOTHING
        else "",
        "unchecked": unchecked,
        "files": files,
        # A base image's holes are its row below, not a second line among the file issues. A key
        # or a risky setting inside the image is an issue like any other.
        "issues": issue_rows(db, [f for f in rows if f.check_id != IMAGE_HOLES], repos.names),
        "images": images,
    }


def accounts(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """The head of the account settings group, from the hosting accounts as /api/cloud lists
    them (expected items already taken out). It counts what the cards show: one per row
    (findings of one kind are one row), a row counting when its worst finding is to fix."""
    connected = [r for r in rows if r["connected"]]
    out = [
        {
            "provider": r["provider"],
            "name": r["name"],
            "connected": r["connected"],
            "status": r["status"],
            "to_fix": sum(
                any(f.get("severity") in TO_FIX for f in row) for row in kind_rows(r["findings"])
            ),
            "checked_at": r["checked_at"],
        }
        for r in rows
    ]
    to_fix = sum(p["to_fix"] for p in out if p["connected"])
    unchecked = [
        f"{r['name']}: the last check failed." for r in connected if r["status"] == "failed"
    ]
    unchecked += [f"{r['name']}: not checked yet." for r in connected if r["status"] is None]
    read = [r for r in connected if r["status"] == "done"]
    if not connected:
        state = NOTHING
    elif to_fix:
        state = ISSUES
    else:
        state = CLEAR if read and not unchecked else NOT_CHECKED
    return {
        "state": state,
        "to_fix": to_fix,
        "read_at": max((r["checked_at"] for r in connected if r["checked_at"]), default=None),
        "note": NOTHING_TEXT["accounts"] if state == NOTHING else "",
        "unchecked": unchecked,
        "providers": out,
    }


def _server(db: Session, server: Server) -> dict[str, Any]:
    newest = db.scalar(
        select(ServerAudit)
        .where(ServerAudit.server_id == server.id)
        .order_by(ServerAudit.id.desc())
        .limit(1)
    )
    done = newest
    if newest is not None and newest.status != "done":
        done = db.scalar(
            select(ServerAudit)
            .where(ServerAudit.server_id == server.id, ServerAudit.status == "done")
            .order_by(ServerAudit.id.desc())
            .limit(1)
        )
    shown, _ = split(db, server_scope(server.id), done.findings if done else [])
    data = (done.data or {}) if done else {}
    packages = data.get("packages") or {}
    states = [p["status"] for p in protections.states(db, server)]
    return {
        "id": server.id,
        "name": server.name,
        "host": server.host,
        "is_local": server.is_local,
        "status": newest.status if newest else None,
        "audited_at": (done.finished_at or done.created_at) if done else None,
        "to_fix": sum(f.get("severity") in TO_FIX for f in shown),
        "protections_on": states.count("on"),
        "protections_off": states.count("off"),
        "packages_to_update": packages.get("packages") if packages.get("checked") else None,
        "reboot_needed": (data.get("kernel") or {}).get("reboot_needed"),
    }


def servers(db: Session, listed: list[Server]) -> dict[str, Any]:
    rows = [_server(db, s) for s in listed]
    to_fix = sum(r["to_fix"] for r in rows)
    unchecked = [f"{r['name']}: the last audit failed." for r in rows if r["status"] == "failed"]
    unchecked += [f"{r['name']}: not audited yet." for r in rows if r["status"] is None]
    if not rows:
        state = NOTHING
    elif to_fix:
        state = ISSUES
    else:
        state = CLEAR if any(r["audited_at"] for r in rows) and not unchecked else NOT_CHECKED
    return {
        "state": state,
        "to_fix": to_fix,
        "read_at": max((r["audited_at"] for r in rows if r["audited_at"]), default=None),
        "note": NOTHING_TEXT["servers"] if state == NOTHING else "",
        "unchecked": unchecked,
        "servers": rows,
    }


def overview(
    db: Session,
    project_id: int | None,
    account_rows: list[dict[str, Any]],
    listed: list[Server],
) -> dict[str, Any]:
    repos = _Repos(db, project_id)
    return {
        "setup_files": setup_files(db, repos),
        "containers": containers(db, repos),
        "accounts": accounts(account_rows),
        "servers": servers(db, listed),
    }
