"""The default permission mix for NEW MCP connections and tokens (MCP → Defaults): one preset or
custom map, stored as JSON in the settings table under `mcp_default_access` (no column of its
own). Only the dashboard's new-token dialog and the OAuth consent page read it, as the choice they
start from; an existing token never changes with it, and a request that names no access still
gets read only. Nothing set, or anything unreadable, is read only: the safe default. For a member
the preselected mix blocks the admin-only tools, so their token never starts out above them.

Uses: app.services.settings, app.services.mcp_permissions. Used by: app.routes.mcp_tokens.
"""

import json
from collections.abc import Mapping

from sqlalchemy.orm import Session

from app.services import mcp_permissions as perms
from app.services.settings import get_setting, set_setting

KEY = "mcp_default_access"


def get_defaults(db: Session) -> tuple[perms.Scope, dict[str, str] | None]:
    """The saved mix in its simplest form; read only when nothing (or nothing valid) is saved."""
    raw = get_setting(db, KEY)
    if not raw:
        return "read", None
    try:
        data = json.loads(raw)
        return perms.normalize(str(data["scope"]), data.get("modes"))
    except (ValueError, KeyError, TypeError, AttributeError):
        return "read", None


def set_defaults(
    db: Session,
    scope: str,
    modes: Mapping[str, str] | None = None,
    tools: list[str] | None = None,
) -> tuple[perms.Scope, dict[str, str] | None]:
    """Check and save a new mix (ValueError for unknown tools, modes or scopes). Read only is
    stored as nothing, so going back to it leaves no trace to misread."""
    scope, stored = perms.normalize(scope, modes, tools)
    value = "" if scope == "read" else json.dumps({"scope": scope, "modes": stored})
    set_setting(db, KEY, value, secret=False)
    return scope, stored


def for_person(
    scope: str, modes: Mapping[str, str] | None, is_admin: bool
) -> tuple[perms.Scope, dict[str, str] | None]:
    """The mix a person's new token starts from: the defaults, with the admin-only tools blocked
    for a member (their token could never run them anyway)."""
    if is_admin:
        return perms.normalize(scope, modes)
    now = perms.modes_of(scope, modes)
    capped = {n: "block" if n in perms.ADMIN_TOOLS else m for n, m in now.items()}
    return perms.normalize("custom", capped)
