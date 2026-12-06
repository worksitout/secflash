"""Vercel: project settings that matter for security. Vercel has no read-only tokens, so the token
can write, but this module only ever sends GET requests, and never reads environment variables,
not even their names. What sits above a project (tokens, domains, the firewall, team defaults) is
in vercel_account.

Uses: worker.jobs.cloud (base, vercel_account, vercel_api). Used by: worker.jobs.cloud.
"""

from typing import Any

from core.findings import FindingIn, Severity
from worker.jobs.cloud import found
from worker.jobs.cloud import vercel_account as account
from worker.jobs.cloud.base import Skipped, api_client, finding
from worker.jobs.cloud.vercel_api import BASE, pages
from worker.jobs.cloud.watch import Watch, switch

VERCEL_APP = ".vercel.app"


def _findings(project: dict[str, Any]) -> list[FindingIn]:
    name = str(project.get("name"))
    place = f"vercel:{name}"
    out: list[FindingIn] = []
    if not project.get("ssoProtection") and not project.get("passwordProtection"):
        out.append(
            finding(
                f"cloud.vercel.previews_public.{name}",
                Severity.info,
                f"{name}: preview deployments are public",
                place,
                "Anyone with a preview link can open unreleased work, and previews often run "
                "with test data or weaker settings.",
                "Turn on Vercel Authentication under Settings, Deployment Protection.",
            )
        )
    if project.get("gitForkProtection") is False:
        out.append(
            finding(
                f"cloud.vercel.fork_protection.{name}",
                Severity.medium,
                f"{name}: pull requests from forks deploy without approval",
                place,
                "Someone outside your team can open a pull request and get their code built "
                "with your project's settings.",
                "Turn on Git Fork Protection under Settings, Git.",
            )
        )
    if project.get("directoryListing") is True:
        out.append(
            finding(
                f"cloud.vercel.directory_listing.{name}",
                Severity.medium,
                f"{name}: directory listing is on",
                place,
                "Visitors can browse the files in a folder with no index page.",
                "Turn off Directory Listing under Settings, Advanced.",
            )
        )
    return out


def _protected(project: dict[str, Any]) -> bool:
    return bool(project.get("ssoProtection") or project.get("passwordProtection"))


def _watch_project(watch: Watch, project: dict[str, Any]) -> None:
    """Notes the project's watched settings, to compare with the next check."""
    key, name = f"project.{project.get('id')}", project.get("name")
    previews = "protected" if _protected(project) else "public"
    watch.note(f"{key}.previews", f"{name}: preview deployments", previews, notable=True)
    if isinstance(project.get("gitForkProtection"), bool):
        fork = switch(project["gitForkProtection"])
        watch.note(f"{key}.fork_protection", f"{name}: Git Fork Protection", fork, notable=True)


def _sites(project: dict[str, Any]) -> list[found.Entry | None]:
    """The project's production addresses that could be apps: its own domains, or its first
    vercel.app address when it has none."""
    production = (project.get("targets") or {}).get("production") or {}
    aliases = [str(a) for a in production.get("alias") or []]
    own = [a for a in aliases if not a.endswith(VERCEL_APP)]
    return [found.app(project.get("name"), a) for a in own or aliases[:1]]


def check(token: str, team_id: str = "") -> tuple[list[FindingIn], dict[str, Any]]:
    skipped = Skipped()
    watch = Watch()
    with api_client(BASE, token) as client:
        projects = pages(client, "v9/projects", "projects", team_id)
        findings = [f for p in projects for f in _findings(p)]
        findings += account.check(client, skipped, watch, team_id, projects)
    for project in projects:
        _watch_project(watch, project)
    data = {
        "projects": [
            {"name": str(p.get("name")), "previews_protected": _protected(p)} for p in projects
        ],
        "skipped": skipped.as_data(),
        "watch": watch.as_data(),
        "found": found.listed(site for p in projects for site in _sites(p)),
    }
    return findings, data
