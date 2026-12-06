"""Neon: the projects an organization API key can see, each one's network and history settings,
whether its default branch is protected, and whether the organization requires two-factor. Neon
has no read-only API keys, so the key can write, but this module only ever sends GET requests and
never asks for connection strings or passwords.

What can be asked of a project depends on the plan, so the organization is read first: IP Allow
is only flagged on Scale (and the older Business and Enterprise plans), protected branches only
on a paid plan. An organization that can't be read leaves both parts unread, never guessed.

API (Bearer key, base https://console.neon.tech/api/v2): GET /projects
(https://neon.com/docs/reference/api/projects/list-projects), GET /organizations/{org_id}
(https://neon.com/docs/reference/api/organizations/get-organization), GET
/projects/{id}/branches (https://neon.com/docs/reference/api/branches/list-project-branches).
Plans: https://neon.com/docs/introduction/ip-allow, https://neon.com/docs/guides/protected-branches.

Uses: worker.jobs.cloud (base, watch). Used by: worker.jobs.cloud.
"""

from functools import partial
from typing import Any
from urllib.parse import quote

import httpx

from core.findings import FindingIn, Severity
from worker.jobs.cloud.base import Missing, Skipped, api_client, finding, get_json
from worker.jobs.cloud.watch import Watch, lines, switch

BASE = "https://console.neon.tech/api/v2/"
LIMIT = 400
MAX_PAGES = 10
MAX_PROJECTS = 100  # each paid project costs a call for its branches
IP_ALLOW_PLANS = ("scale", "business", "enterprise")
PAID_PLANS = ("launch", *IP_ALLOW_PLANS)
PLAN_IDS = ("cloud.neon.open_to_all.", "cloud.neon.branch_unprotected.")


def _projects(client: httpx.Client) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    query: dict[str, Any] = {"limit": LIMIT}
    for _ in range(MAX_PAGES):
        page = get_json(client, "projects", query) or {}
        batch = [p for p in page.get("projects") or [] if isinstance(p, dict)]
        out += batch
        cursor = (page.get("pagination") or {}).get("cursor")
        if len(batch) < LIMIT or not cursor:
            break
        query = {**query, "cursor": cursor}
    return out


def _branches(client: httpx.Client, project: str) -> list[dict[str, Any]]:
    page = get_json(client, f"projects/{quote(project, safe='')}/branches") or {}
    return [b for b in page.get("branches") or [] if isinstance(b, dict)]


def _organization(client: httpx.Client, org: str) -> dict[str, Any]:
    out = get_json(client, f"organizations/{quote(org, safe='')}")
    return out if isinstance(out, dict) else {}


def _no_organization() -> None:
    raise Missing("The project names no organization.")


def _plan(org: dict[str, Any] | None) -> str:
    return str((org or {}).get("plan") or "").lower()


def _settings(project: dict[str, Any]) -> dict[str, Any]:
    s = project.get("settings")
    return s if isinstance(s, dict) else {}


def _allowed_ips(project: dict[str, Any]) -> list[str]:
    allowed = _settings(project).get("allowed_ips") or {}
    return [str(ip) for ip in allowed.get("ips") or []] if isinstance(allowed, dict) else []


def _project_findings(project: dict[str, Any], plan: str | None) -> list[FindingIn]:
    """plan is None when the organization couldn't be read: plan-bound checks are skipped."""
    pid, name = project.get("id"), str(project.get("name") or project.get("id"))
    where = f"neon:{name}"
    settings = _settings(project)
    out: list[FindingIn] = []
    blocked = settings.get("block_public_connections") is True
    if plan in IP_ALLOW_PLANS and not _allowed_ips(project) and not blocked:
        out.append(
            finding(
                f"cloud.neon.open_to_all.{pid}",
                Severity.medium,
                f"Neon project {name} accepts connections from any address",
                where,
                "The plan has IP Allow, but the project lists no allowed addresses.",
                "In Neon, open the project, Settings, Networking, and add your addresses under "
                "IP Allow.",
            )
        )
    if project.get("history_retention_seconds") == 0:
        out.append(
            finding(
                f"cloud.neon.no_history.{pid}",
                Severity.medium,
                f"Neon project {name} keeps no restore history",
                where,
                "The history window is zero, so instant restore is off.",
                "In Neon, open the project, Settings, Postgres, and raise the History window.",
            )
        )
    if settings.get("enable_logical_replication") is True:
        out.append(
            finding(
                f"cloud.neon.logical_replication.{pid}",
                Severity.info,
                f"Neon project {name} has logical replication on",
                where,
                "A role allowed to replicate can stream every change somewhere else.",
                "Check which services subscribe, and remove the ones you no longer use.",
            )
        )
    return out


def _branch_finding(project: dict[str, Any], branches: list[dict[str, Any]]) -> list[FindingIn]:
    pid, name = project.get("id"), str(project.get("name") or project.get("id"))
    main = next((b for b in branches if b.get("default") is True), None)
    if main is None or main.get("protected") is not False:
        return []
    return [
        finding(
            f"cloud.neon.branch_unprotected.{pid}",
            Severity.info,
            f"Neon project {name}: default branch isn't protected",
            f"neon:{name}",
            f"The default branch {main.get('name')} can be deleted or reset by mistake.",
            "In Neon, open the project, Branches, the default branch, and click Protect.",
            {"branch": str(main.get("name"))},
        )
    ]


def _org_finding(org_id: str, org: dict[str, Any]) -> list[FindingIn]:
    if org.get("require_mfa") is not False:
        return []
    name = str(org.get("name") or org_id)
    return [
        finding(
            f"cloud.neon.org_mfa.{org_id}",
            Severity.info,
            f"Neon organization {name} doesn't require two-factor",
            f"neon:{name}",
            "Members can sign in with a password alone.",
            "In Neon, open the organization's Settings and require two-factor for members.",
        )
    ]


def _watch(watch: Watch, project: dict[str, Any]) -> None:
    pid, name = project.get("id"), project.get("name")
    watch.note(
        f"project.{pid}.allowed_ips",
        f"{name}: IP Allow",
        lines(_allowed_ips(project)),
        notable=True,
    )
    replication = _settings(project).get("enable_logical_replication")
    if isinstance(replication, bool):
        watch.note(
            f"project.{pid}.logical_replication",
            f"{name}: logical replication",
            switch(replication),
        )


def check(token: str) -> tuple[list[FindingIn], dict[str, Any]]:
    skipped, watch = Skipped(), Watch()
    findings: list[FindingIn] = []
    orgs: dict[str, dict[str, Any] | None] = {}
    with api_client(BASE, token) as client:
        projects = _projects(client)
        for org_id in sorted({str(p["org_id"]) for p in projects if p.get("org_id")}):
            org = skipped.read_item(
                "Organization settings",
                "an organization API key",
                ("cloud.neon.org_mfa.", *PLAN_IDS),
                partial(_organization, client, org_id),
            )
            orgs[org_id] = org
            if org is not None:
                findings += _org_finding(org_id, org)
                if isinstance(org.get("require_mfa"), bool):
                    watch.note(
                        f"org.{org_id}.require_mfa",
                        f"{org.get('name')}: require 2FA",
                        switch(org["require_mfa"]),
                        notable=True,
                    )
        for project in projects[:MAX_PROJECTS]:
            org_id = str(project.get("org_id") or "")
            org = orgs.get(org_id)
            plan = _plan(org) if org is not None else None
            if not org_id:  # the plan can't be known: those parts are not read, not guessed
                skipped.read_item("Organization settings", "", PLAN_IDS, _no_organization)
            findings += _project_findings(project, plan)
            _watch(watch, project)
            if plan in PAID_PLANS:
                branches = skipped.read_item(
                    "Branches",
                    "an API key that can read branches",
                    (f"cloud.neon.branch_unprotected.{project.get('id')}",),
                    partial(_branches, client, str(project.get("id"))),
                )
                findings += _branch_finding(project, branches or [])
    data = {
        "projects": [
            {
                "name": str(p.get("name") or p.get("id")),
                "region": str(p.get("region_id") or ""),
                "allowed_ips": len(_allowed_ips(p)),
            }
            for p in projects
        ],
        "plans": {k: _plan(v) for k, v in orgs.items() if v is not None},
        "skipped": skipped.as_data(),
        "watch": watch.as_data(),
        "found": [],
    }
    return findings, data
