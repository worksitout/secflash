"""Supabase, with a scoped access token: Supabase's own security advisors per project, such as
tables without row level security, and whether the database has point-in-time restore or a recent
backup. What a project leaves open is in supabase_exposure, and who can get in (login settings,
members without MFA) in supabase_auth. A token without the permission for a part says so for that
part and the advisors still run. It reads settings and what the advisors say, never any table
data. Only ever sends GET requests.

Uses: worker.jobs.cloud (base, backups, supabase_auth, supabase_exposure).
Used by: worker.jobs.cloud.
"""

from functools import partial
from typing import Any

from core.findings import FindingIn, Severity
from worker.jobs.cloud import found
from worker.jobs.cloud import supabase_auth as auth
from worker.jobs.cloud import supabase_exposure as exposure
from worker.jobs.cloud.backups import days_since, newest
from worker.jobs.cloud.base import Skipped, api_client, finding, get_json
from worker.jobs.cloud.watch import Watch

BASE = "https://api.supabase.com/v1/"
LEVELS = {"ERROR": Severity.critical, "WARN": Severity.medium}
RECENT_BACKUP_DAYS = 2  # paid plans back up daily


def _finding(project: str, lint: dict[str, Any]) -> FindingIn:
    name = str(lint.get("name") or "advisor")
    key = str(lint.get("cache_key") or name)
    return finding(
        f"cloud.supabase.{name}.{key}",
        LEVELS.get(str(lint.get("level")), Severity.info),
        f"{project}: {lint.get('title') or name}",
        f"supabase:{project}",
        str(lint.get("detail") or lint.get("description") or ""),
        str(lint.get("remediation") or "Open the project's Security Advisor in Supabase."),
        {"advisor": name},
    )


def _backup_finding(project: str, ref: Any, state: dict[str, Any]) -> list[FindingIn]:
    """No point-in-time restore and no finished backup in the last days. Free projects have neither,
    so the words say what to do without an upgrade too."""
    done = [b for b in state.get("backups") or [] if b.get("status") == "COMPLETED"]
    latest = newest(b.get("inserted_at") for b in done)
    if state.get("pitr_enabled") or (latest and days_since(latest) <= RECENT_BACKUP_DAYS):
        return []
    if latest is None:
        title = f"{project}: the database has no backup"
    else:
        title = f"{project}: the newest database backup is {days_since(latest)} days old"
    return [
        finding(
            f"cloud.supabase.no_backup.{ref}",
            Severity.medium,
            title,
            f"supabase:{project}",
            "Point-in-time restore is off and Supabase holds no recent backup, so a bad "
            "migration or a deleted table can't be undone. Free projects get no backups.",
            "Use a plan with daily backups or turn on point-in-time restore. On Free, save a "
            "dump yourself on a timer with supabase db dump.",
        )
    ]


def check(token: str) -> tuple[list[FindingIn], dict[str, Any]]:
    findings: list[FindingIn] = []
    rows: list[dict[str, Any]] = []
    skipped = Skipped()
    watch = Watch()
    with api_client(BASE, token) as client:
        projects = get_json(client, "projects") or []
        for project in projects:
            ref, name = project.get("id"), str(project.get("name"))
            lints = get_json(client, f"projects/{ref}/advisors/security").get("lints") or []
            findings += [_finding(name, lint) for lint in lints]
            state = skipped.read(
                "Database backups",
                "Backups: Read",
                ["cloud.supabase.no_backup."],
                partial(get_json, client, f"projects/{ref}/database/backups"),
            )
            findings += _backup_finding(name, ref, state) if state is not None else []
            findings += exposure.check(client, skipped, watch, name, ref)
            said = {str(lint.get("name")) for lint in lints}
            findings += auth.project(client, skipped, name, ref, said)
            rows.append(
                {
                    "name": name,
                    "issues": len(lints),
                    "pitr": state.get("pitr_enabled") if state is not None else None,
                }
            )
        organizations = {str(p["organization_id"]) for p in projects if p.get("organization_id")}
        findings += auth.members(client, skipped, organizations)
    # Supabase gives a project no address field: its API lives at <ref>.supabase.co.
    sites = [found.app(p.get("name"), f"{p.get('id')}.supabase.co") for p in projects]
    data = {
        "projects": rows,
        "skipped": skipped.as_data(),
        "watch": watch.as_data(),
        "found": found.listed(sites),
    }
    return findings, data
