"""Roles: Admin and Member. A member sees everything, starts scans and re-checks, works issues
(ignore, mark as expected, reopen, mark fixed, bulk), exports, and cancels or retries any scan.
Only an admin deletes apps, servers, projects or scans, approves pending apps, pauses monitoring,
manages users and invites, keys and integrations, alert settings, data retention, other people's
MCP tokens, and the app and server settings that change what everyone's scans do. The API
enforces this (app.deps.admin_user and the checks here); the dashboard only hides what a member
can't use. The last admin can't be demoted or removed, so the install always has one.

Uses: app.models.User. Used by: app.routes (apps, servers, scans, auth), app.mcptools.
"""

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import User
from app.services.actor import person_name

ADMINS_ONLY = "admins only"

# App settings a member may change, per App settings block: General's name and project (labels
# and grouping only) and Email and domain's DKIM selectors (only adds DNS lookups of the app's own
# domain). Every other block changes what everyone's scans do or holds a credential: Monitoring
# (pause), Schedule and ports (the SSRF guard's extra ports), Pages to scan, Scan scope, Repo and
# repo scope (the install's GitHub token), API files (where ZAP sends attacks), Load test
# defaults, Test login (a stored password) and Danger zone.
MEMBER_APP_FIELDS = frozenset({"name", "project_id", "dkim_selectors"})
# Server settings a member may change: the name only (SSH port and schedule are admin).
MEMBER_SERVER_FIELDS = frozenset({"name"})


def refuse_member(what: str) -> HTTPException:
    return HTTPException(status.HTTP_403_FORBIDDEN, f"{ADMINS_ONLY}: {what}")


def check_member_fields(user: User, changed: set[str], allowed: frozenset[str], what: str) -> None:
    """Refuse a member's change to any field outside `allowed` (an admin may change all)."""
    if user.is_admin:
        return
    locked = sorted(changed - allowed)
    if locked:
        raise refuse_member(f"{what} ({', '.join(locked)})")


def guard_last_admin(db: Session, target: User, what: str) -> None:
    """Refuse to demote or remove the only admin left (counted under a lock, so two admins
    demoting each other at once can't both succeed)."""
    if not target.is_admin:
        return
    admins = list(db.scalars(select(User.id).where(User.is_admin.is_(True)).with_for_update()))
    if len(admins) <= 1:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"{person_name(target)} is the last admin and can't be {what}. Make someone else an "
            "admin first.",
        )
