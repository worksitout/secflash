"""Vercel, beyond a project's own settings: an access token Vercel marked as leaked, a domain about
to run out or not verified, a project with the firewall off, and a team whose new projects start
unprotected. Keeps ids, names of domains and projects, dates and switches only: never a token's
name, where it leaked, or anything about environment variables. A part the token can't read says
so and the rest runs.

Uses: worker.jobs.cloud (base, vercel_api). Used by: worker.jobs.cloud.vercel.
"""

from datetime import UTC, datetime
from functools import partial
from typing import Any

import httpx

from core.findings import FindingIn, Severity
from worker.jobs.cloud.base import Skipped, finding, get_json, or_none
from worker.jobs.cloud.vercel_api import pages, scope
from worker.jobs.cloud.watch import Watch, switch

EXPIRY_DAYS = 30
FIREWALL = "v1/security/firewall/config/active"


def _leaked(tokens: list[dict[str, Any]]) -> list[FindingIn]:
    return [
        finding(
            f"cloud.vercel.token_leaked.{t.get('id')}",
            Severity.medium,
            "Vercel marked an access token as leaked",
            "vercel:account",
            "Vercel found this token somewhere public. Whoever has it can deploy, read "
            "settings and change projects as you.",
            "Under Account Settings, Tokens, delete the token marked as leaked and create a "
            "new one for whatever used it.",
            {"token_id": str(t.get("id"))},
        )
        for t in tokens
        if t.get("leakedAt")
    ]


def _days_left(expires_at: Any) -> int | None:
    """Days until a Vercel timestamp (milliseconds); None when there is none: a domain bought
    elsewhere."""
    if not isinstance(expires_at, int | float):
        return None
    return (datetime.fromtimestamp(expires_at / 1000, UTC) - datetime.now(UTC)).days


def _domains(domains: list[dict[str, Any]]) -> list[FindingIn]:
    out: list[FindingIn] = []
    for domain in domains:
        name = str(domain.get("name"))
        left = _days_left(domain.get("expiresAt"))
        if left is not None and left <= EXPIRY_DAYS:
            when = f"runs out in {left} days" if left >= 0 else "has run out"
            out.append(
                finding(
                    f"cloud.vercel.domain_expiring.{name}",
                    Severity.medium,
                    f"{name} {when}",
                    f"vercel:{name}",
                    "When a domain runs out the site and its email stop, and someone else "
                    "can register it and receive what was meant for you.",
                    "Renew it under Domains in Vercel, and turn on auto-renewal.",
                    {"days_left": left},
                )
            )
        if domain.get("verified") is False:
            out.append(
                finding(
                    f"cloud.vercel.domain_unverified.{name}",
                    Severity.medium,
                    f"{name} isn't verified on Vercel",
                    f"vercel:{name}",
                    "Vercel can't confirm the domain is yours, so it may not serve your "
                    "project, and another Vercel account can still claim it.",
                    "Open the domain under Domains in Vercel and add the DNS record it asks "
                    "for, or remove the domain if you no longer use it.",
                )
            )
    return out


def _firewall_off(client: httpx.Client, team_id: str, project: dict[str, Any]) -> bool | None:
    """Whether the project's firewall is off. None when Vercel has no firewall setup for it."""
    params = scope(team_id, projectId=project.get("id"))
    config = or_none(partial(get_json, client, FIREWALL, params))
    enabled = (config or {}).get("firewallEnabled")
    return (not enabled) if isinstance(enabled, bool) else None


def _firewall(
    client: httpx.Client, skipped: Skipped, watch: Watch, team_id: str, project: dict[str, Any]
) -> list[FindingIn]:
    name = str(project.get("name"))
    off = skipped.try_read(
        "Firewall",
        "",
        [f"cloud.vercel.firewall_off.{name}"],
        partial(_firewall_off, client, team_id, project),
    )
    if off is not None:
        key = f"project.{project.get('id')}.firewall"
        watch.note(key, f"{name}: Vercel firewall", switch(not off), notable=True)
    if not off:
        return []
    return [
        finding(
            f"cloud.vercel.firewall_off.{name}",
            Severity.medium,
            f"{name}: the Vercel firewall is off",
            f"vercel:{name}",
            "Vercel still stops large floods by itself, but your own rules, rate limits and "
            "managed rulesets don't run for this project.",
            "Open the project's Firewall tab in Vercel and turn it on.",
        )
    ]


def _team(team_id: str, team: dict[str, Any]) -> list[FindingIn]:
    """New projects start with no deployment protection. Says nothing when the team's answer
    doesn't carry the setting."""
    default = team.get("defaultDeploymentProtection")
    if not isinstance(default, dict):
        return []
    if default.get("ssoProtection") or default.get("passwordProtection"):
        return []
    return [
        finding(
            f"cloud.vercel.team_default_protection.{team_id}",
            Severity.info,
            "New Vercel projects start with public previews",
            "vercel:team",
            "The team's default leaves a new project's preview deployments open to anyone "
            "with the link, until someone remembers to protect them.",
            "Under the team's Settings, Deployment Protection, set the default for new "
            "projects to Vercel Authentication.",
        )
    ]


def check(
    client: httpx.Client,
    skipped: Skipped,
    watch: Watch,
    team_id: str,
    projects: list[dict[str, Any]],
) -> list[FindingIn]:
    """The findings above the projects. Also notes each project's firewall switch on `watch`."""
    tokens = skipped.try_read(
        "Leaked tokens",
        "a token made under your own account",
        ["cloud.vercel.token_leaked."],
        partial(pages, client, "v5/user/tokens", "tokens", ""),
    )
    domains = skipped.try_read(
        "Domains",
        "",
        ["cloud.vercel.domain_expiring.", "cloud.vercel.domain_unverified."],
        partial(pages, client, "v5/domains", "domains", team_id),
    )
    out = _leaked(tokens or []) + _domains(domains or [])
    for project in projects:
        out += _firewall(client, skipped, watch, team_id, project)
    if team_id:
        team = skipped.try_read(
            "Team defaults",
            "",
            [f"cloud.vercel.team_default_protection.{team_id}"],
            partial(get_json, client, f"v2/teams/{team_id}"),
        )
        out += _team(team_id, team) if isinstance(team, dict) else []
    return out
