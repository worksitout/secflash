"""The Protections page's one read: the catalogue (core.protection_catalogue) with each tool's
state joined in, and "Check now". A state comes only from what SecFlash already knows:
- server tools: the last Verify of the box SecFlash runs on (app.services.protections);
- site and domain tools: each active app's newest web firewall, email and DNS check result;
- repo tools: the GitHub settings the Cloud check last read, per repo;
- the heartbeat: whether its address is set.
Over several apps or repos the state is rolled up: On when all have it, Off when none, otherwise
"On for 2 of 3 apps". A tool with nothing known has no state at all. Check now queues the same
read-only jobs as the Server page's Verify and the Cloud page's check; nothing runs in the request.

Uses: core.protection_catalogue, core.protections, core.config, app.models, app.services
(protections, settings), worker.jobs.cloud. Used by: app.routes.protections.
"""

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import App, CheckResult, CloudCheck, Server, ServerProtection
from app.services import protections
from app.services.settings import is_set
from core.config import get_settings
from core.protection_catalogue import CATALOGUE, CATEGORIES, TOOLS, Tool
from core.protections import BY_ID
from worker.jobs.cloud import PROVIDERS
from worker.jobs.cloud.run import start_check

ON, OFF, ATTENTION = "on", "off", "attention"
LABEL = {ON: "On", OFF: "Off", ATTENTION: "Needs attention"}
GITHUB = "github"
# The check result each per-app source reads.
RESULT_OF = {"waf": "waf_present", "dmarc": "email_dns", "dnssec": "dns_hygiene"}
# The GitHub settings each repo tool needs, as the Cloud check names them.
REPO_PARTS = {
    "dependabot": ("dependabot_alerts", "dependabot_updates"),
    "push_protection": ("secret_scanning", "push_protection"),
}

Part = dict[str, str]  # {"name": the app or repo, "state": on, off or attention}


class NothingToCheck(Exception):
    pass


def roll_up(parts: list[Part], noun: str) -> tuple[str | None, str]:
    """One state and its words for several apps or repos; (None, "") when nothing is known."""
    if not parts:
        return None, ""
    on = sum(1 for p in parts if p["state"] == ON)
    if on == len(parts):
        return ON, LABEL[ON]
    if all(p["state"] == OFF for p in parts):
        return OFF, LABEL[OFF]
    if on:
        return ATTENTION, f"On for {on} of {len(parts)} {noun}"
    return ATTENTION, LABEL[ATTENTION]


def _half_done(registry_id: str, evidence: dict[str, Any]) -> bool:
    """Off, but partly set up: that needs a look more than something never installed."""
    if registry_id == "backups":
        return bool(evidence.get("last_ok"))
    if registry_id == "crowdsec":
        return bool(evidence.get("crowdsec") or evidence.get("firewall_bouncer"))
    if registry_id in ("fail2ban", "auto_patches", "ufw", "aide"):
        return bool(evidence.get("installed"))
    return False


def _server_state(
    tool: Tool, local: Server | None, rows: dict[str, ServerProtection]
) -> dict[str, Any]:
    if local is None:
        return {}
    item = protections.item_out(BY_ID[tool.registry], local, rows.get(tool.registry))
    out: dict[str, Any] = {"checkable": item["verifiable"], "checking": item["verifying"]}
    if item["status"] not in (ON, OFF):  # unknown, not in use: no state at all
        return out
    state = item["status"]
    if state == OFF and _half_done(tool.registry, item["evidence"]):
        state = ATTENTION
    return {
        **out,
        "state": state,
        "state_label": LABEL[state],
        # Why it is off. An "on" needs no reason, and Verify's note there is about how it looked.
        "detail": item["detail"] if state != ON else "",
        "checked_at": item["verified_at"],
    }


def _newest_results(db: Session, source: str, app_ids: list[int]) -> dict[int, dict[str, Any]]:
    """Each app's newest result of one check that really saw the site (not a firewall block)."""
    if not app_ids:
        return {}
    newest = (
        select(func.max(CheckResult.id))
        .where(
            CheckResult.source == source,
            CheckResult.app_id.in_(app_ids),
            CheckResult.data["blocked"].as_string().is_(None),
        )
        .group_by(CheckResult.app_id)
    )
    rows = db.scalars(select(CheckResult).where(CheckResult.id.in_(newest)))
    return {r.app_id: r.data or {} for r in rows}


def _app_state(source: str, data: dict[str, Any]) -> str | None:
    """What one app's check result says about this tool; None when it says nothing."""
    if source == "waf":
        seen = data.get("detected")
        return None if seen is None else (ON if seen else OFF)
    if source == "dnssec":
        signed = data.get("dnssec")
        return None if signed is None else (ON if signed else OFF)
    if "dmarc" not in data:  # dmarc: the record must also say where the reports go
        return None
    records = data["dmarc"] or []
    if not records:
        return OFF
    return ON if "rua=" in str(records[0]).lower() else ATTENTION


def _apps_state(db: Session, source: str, apps: list[App]) -> dict[str, Any]:
    results = _newest_results(db, RESULT_OF[source], [a.id for a in apps])
    parts: list[Part] = []
    for app in apps:
        state = _app_state(source, results.get(app.id, {}))
        if state is not None:
            parts.append({"name": app.host or app.name, "state": state})
    state, label = roll_up(parts, "apps")
    if state is None:
        return {}
    return {"state": state, "state_label": label, "parts": parts}


def _repo_state(values: list[str]) -> str | None:
    """Both settings of one repo: on, off, half (attention), or None when GitHub didn't say."""
    if not values or any(v not in (ON, OFF) for v in values):
        return None
    if all(v == ON for v in values):
        return ON
    return OFF if all(v == OFF for v in values) else ATTENTION


def _github_state(db: Session, source: str, row: CloudCheck | None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "checkable": is_set(db, PROVIDERS[GITHUB].secret),
        "checking": row is not None and row.status in ("queued", "running"),
    }
    parts: list[Part] = []
    for repo in ((row.data or {}).get("repos") or []) if row else []:
        settings = repo.get("parts") or {}
        state = _repo_state([str(settings.get(k, "")) for k in REPO_PARTS[source]])
        if state is not None:
            parts.append({"name": str(repo.get("repo", "")), "state": state})
    state, label = roll_up(parts, "repos")
    if state is None or row is None:
        return out
    return {
        **out,
        "state": state,
        "state_label": label,
        "parts": parts,
        "checked_at": row.checked_at,
    }


def _heartbeat_state(db: Session) -> dict[str, Any]:
    on = is_set(db, "heartbeat_url") or bool(get_settings().heartbeat_url)
    state = ON if on else OFF
    return {"state": state, "state_label": LABEL[state]}


def _tool_out(tool: Tool, state: dict[str, Any]) -> dict[str, Any]:
    other = TOOLS.get(tool.alternative)
    return {
        "id": tool.id,
        "category": tool.category,
        "name": tool.name,
        "by": tool.by,
        "sentence": tool.sentence,
        "what": tool.what,
        "cost": tool.cost,
        "memory": tool.memory,
        "steps": [{"label": s.label, "cmd": s.cmd} for s in tool.all_steps],
        "account": {"label": tool.account.label, "url": tool.account.url} if tool.account else None,
        "link": {"label": tool.link.label, "url": tool.link.url},
        "after": tool.after,
        "alternative": {"id": other.id, "name": other.name} if other else None,
        "logo": tool.logo,
        "icon": tool.icon,
        "state": None,
        "state_label": "",
        "detail": "",
        "parts": [],
        "checked_at": None,
        "checkable": False,
        "checking": False,
        **state,
    }


def page(db: Session, local: Server | None) -> dict[str, Any]:
    """Every category and tool, with its state. `local` is the box SecFlash runs on, if any."""
    rows: dict[str, ServerProtection] = {}
    if local is not None:
        found = db.scalars(select(ServerProtection).where(ServerProtection.server_id == local.id))
        rows = {r.protection_id: r for r in found}
    # Active apps only: a paused or pending app isn't being looked at, and a preview is its parent.
    apps = list(
        db.scalars(
            select(App).where(App.status == "active", App.parent_id.is_(None)).order_by(App.id)
        )
    )
    github = db.get(CloudCheck, GITHUB)
    tools = []
    for tool in CATALOGUE:
        source = tool.state_source
        if source == "server":
            state = _server_state(tool, local, rows)
        elif source in RESULT_OF:
            state = _apps_state(db, source, apps)
        elif source in REPO_PARTS:
            state = _github_state(db, source, github)
        elif source == "heartbeat":
            state = _heartbeat_state(db)
        else:
            state = {}
        tools.append(_tool_out(tool, state))
    return {
        "categories": [{"id": c, "name": name, "protects": what} for c, name, what in CATEGORIES],
        "tools": tools,
    }


def check(db: Session, local: Server | None, tool_id: str, *, actor: str = "user") -> None:
    """Queue the read-only job that refreshes this tool's state. KeyError for an unknown tool,
    NothingToCheck when it has none; protections.VerifyBusy and ValueError as Verify raises."""
    tool = TOOLS[tool_id]
    if tool.registry:
        if local is None:
            raise NothingToCheck("This is read on the server SecFlash runs on.")
        protections.start_verify(db, local, [tool.registry], actor=actor)
    elif tool.source in REPO_PARTS:
        if not is_set(db, PROVIDERS[GITHUB].secret):
            raise NothingToCheck("Connect GitHub under Integrations first.")
        start_check(db, GITHUB)
    else:
        raise NothingToCheck("This one is read on each report.")
