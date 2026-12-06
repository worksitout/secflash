"""What an MCP token may do with each tool: Allow (runs right away), Ask first (the call waits for
a person to approve it in the dashboard, app.services.mcp_approvals) or Block (never). Every tool
is in TOOLS with its group (read, change, scan, notify); a token is a preset ("read": reads Allow,
the rest Block, the default; "careful": reads Allow, the rest Ask first; "full": everything Allow,
today's and future tools; "checks", Editor and installs: only check_file, check_package and
check_packages) or "custom" (its own tool → mode map; a tool missing there is Block). A
tool missing from TOOLS is never callable. The danger zone is apart from all of that: DANGER has
three permissions (manage apps and servers, start attack-style checks, set keys write-only), each
a switch that is off unless an admin turns it on for one token in the dashboard, each with its own
tools (DANGER_TOOLS) that no preset, "full" included, ever grants (app.services.mcp_danger has the
rules). NEVER lists what MCP can't do whatever is set. Maps stored with the names from before the
tools were merged keep working through RENAMED (each old tool → its replacement, in the same
group).
A token can never do more than the person who made it: ADMIN_TOOLS (and ADMIN_PARTS of a tool)
are admin-only in the dashboard too, so a member's token can't run them whatever its modes say
(app.mcptools.common checks it on every call and app.services.mcp_approvals when an approved call
runs).

Uses: nothing (plain data). Used by: app.mcp_server, app.mcptools.common, app.services
(mcp_oauth, mcp_tokens, mcp_approvals), app.routes (mcp_tokens, mcp_oauth, mcp_approvals).
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Literal, cast

Scope = Literal["read", "careful", "full", "checks", "custom"]
SCOPES: tuple[Scope, ...] = ("read", "careful", "full", "checks", "custom")
PRESETS: tuple[Scope, ...] = ("read", "careful", "full", "checks")
# The "checks" preset (Editor and installs): only the tools the editor add-on and the agents'
# hooks call, so a token kept on a laptop or in a hook reads nothing else.
CHECK_TOOLS = frozenset({"check_file", "check_package", "check_packages"})
Mode = Literal["allow", "ask", "block"]
MODES: tuple[Mode, ...] = ("allow", "ask", "block")
# The most permissive wins when two old names merge into one tool (as a union of ticks did).
_RANK = {"block": 0, "ask": 1, "allow": 2}


@dataclass(frozen=True)
class Group:
    id: str
    label: str
    text: str


@dataclass(frozen=True)
class Tool:
    group: str
    label: str
    # A short quiet note for the tool tables ("max 5 an hour"); empty when there is none.
    note: str = ""


@dataclass(frozen=True)
class Preset:
    id: Scope
    label: str
    text: str


GROUPS = [
    Group(
        "read",
        "Read",
        "Looks at SecFlash's own records, or checks a file or package your agent sends. Changes "
        "nothing.",
    ),
    Group(
        "change",
        "Change",
        "Changes SecFlash's own records. Apps added this way wait for your approval.",
    ),
    Group(
        "scan",
        "Run reports",
        "Sends plain, look-only requests to your apps and servers. At most 5 an hour per token.",
    ),
    Group(
        "notify",
        "Send messages",
        "Sends a message through your connected alert channels. At most 5 an hour per token.",
    ),
]

TOOLS: dict[str, Tool] = {
    # Read
    "get_apps": Tool("read", "Projects and apps"),
    "get_app": Tool("read", "One app: scores, uptime, speed, scope, RE plan, trends, repo scan"),
    "get_issues": Tool("read", "Issues, or one with its fix and evidence"),
    "get_scans": Tool("read", "Reports (also running ones) and their exports"),
    "get_servers": Tool("read", "Servers and their latest audit"),
    "get_alerts": Tool("read", "Alerts, alert settings and connected integrations (no secrets)"),
    "get_activity": Tool("read", "Activity log"),
    "get_approvals": Tool("read", "The token's own Ask first requests and their results"),
    "get_threats": Tool("read", "New holes matched against what you run, with what to do"),
    "get_inventory": Tool("read", "What an app is made of: packages, stack, domains and more"),
    "check_file": Tool("read", "Check a file the agent just wrote (never kept)", "max 30 a minute"),
    "check_package": Tool(
        "read", "Check a package before it is added (asks OSV.dev)", "max 20 a minute"
    ),
    "check_packages": Tool(
        "read",
        "Check the packages of an install command before it runs (asks npm, PyPI and OSV.dev)",
        "max 20 a minute",
    ),
    # Change
    "add_app": Tool("change", "Add apps", "waits for your approval · max 10 an hour"),
    "update_issues": Tool("change", "Ignore or reopen issues", "not critical ones"),
    "update_app_settings": Tool("change", "Set report and audit schedules and scan scope"),
    "update_alerts": Tool("change", "Turn alert kinds on or off, mark alerts seen"),
    "update_alert_rules": Tool(
        "change", "Change what each alert channel gets: apps, kinds, quiet hours, rate limit"
    ),
    # Run reports
    "run_scan": Tool("scan", "Start reports and re-checks", "look-only · max 5 an hour"),
    "run_server_audit": Tool("scan", "Start a server audit", "outside-in · max 5 an hour"),
    # Send messages
    "send_test_alert": Tool("notify", "Send a test alert", "a real message · max 5 an hour"),
}

PRESET_INFO = [
    Preset("read", "Read only", "Reads run right away; nothing else runs."),
    Preset("careful", "Careful", "Reads run right away; changes, reports and messages ask first."),
    Preset("full", "Full access", "Everything runs right away, also tools added later."),
    Preset(
        "checks",
        "Editor and installs",
        "Only the file and package checks run, for the editor add-on and your agent's hooks.",
    ),
]

# The tools from before they were merged (29 → 14) and the tool that does their job now, always
# in the same group. A token's stored map may still name old tools: it gets their replacements.
RENAMED: dict[str, str] = {
    "list_projects": "get_apps",
    "list_apps": "get_apps",
    "get_speed": "get_app",
    "get_scan_scope": "get_app",
    "get_re_plan": "get_app",
    "list_findings": "get_issues",
    "get_finding": "get_issues",
    "list_scans": "get_scans",
    "get_scan": "get_scans",
    "list_reports": "get_scans",
    "get_latest_report": "get_scans",
    "export_report": "get_scans",
    "list_servers": "get_servers",
    "get_server_posture": "get_servers",
    "list_alerts": "get_alerts",
    "get_alert_settings": "get_alerts",
    "get_integrations": "get_alerts",
    "list_activity": "get_activity",
    "set_finding_status": "update_issues",
    "set_schedule": "update_app_settings",
    "set_scan_scope": "update_app_settings",
    "set_alert_kinds": "update_alerts",
    "mark_alerts_seen": "update_alerts",
    "rescan_finding": "run_scan",
}

# Shown locked in the dashboard: what no token can do over MCP, whatever is set.
NEVER = [
    "Approve Ask first requests, its own or another token's",
    "Read keys and channel secrets",
    "Users, invites, sign-in, two-factor, sessions and MCP tokens",
]


@dataclass(frozen=True)
class Danger:
    id: str
    label: str
    # One line that says exactly what the switch allows.
    text: str
    tools: tuple[str, ...]


# The danger zone (owner decision 2026-11-11): each a switch per token,
# off unless an admin turns it on in the dashboard. Never part of a preset, the defaults, the
# OAuth consent page or anything a token can reach itself.
DANGER = [
    Danger(
        "manage",
        "Manage apps and servers",
        "Approve a pending app (also one this token added), pause, resume or delete an app "
        "(to Trash for 30 days), and add a server.",
        ("manage_app", "add_server"),
    ),
    Danger(
        "attack",
        "Start attack-style checks",
        "Start a ZAP full scan, load test or API testing on an app approved in the dashboard. "
        "Real attacks and heavy traffic; never on a schedule.",
        ("run_attack_check",),
    ),
    Danger(
        "secrets",
        "Set keys and channel secrets",
        "Save a key or a channel's secret address, such as a GitHub token or a webhook. "
        "Write-only: a saved value is never read back.",
        ("set_secret",),
    ),
]
DANGER_IDS: tuple[str, ...] = tuple(d.id for d in DANGER)
DANGER_LABELS = {d.id: d.label for d in DANGER}
# Each danger-zone tool and the switch it needs. None of them is in TOOLS, so no mode, preset or
# Ask first ever reaches them.
DANGER_TOOLS: dict[str, str] = {tool: d.id for d in DANGER for tool in d.tools}
# A token with any switch on must expire: at most this many days ahead, this many by default.
DANGER_MAX_DAYS = 90
DANGER_DEFAULT_DAYS = 30

# What only an admin may do, so a member's token never runs it (app.services.roles has the same
# rules for the dashboard): the schedule and scan scope are admin-only App settings blocks, a
# test alert goes through the admin-only alert channels, and channel rules are admin-only
# notification settings.
ADMIN_TOOLS = frozenset({"update_app_settings", "send_test_alert", "update_alert_rules"})
# Tools a member's token may call, with a part only an admin may use (checked inside the tool).
ADMIN_PARTS = {"update_alerts": "turning alert kinds on or off"}

READ_TOOLS = frozenset(n for n, t in TOOLS.items() if t.group == "read")
# Allow or Block only: asking first to read your own requests would never end, a file sent to
# check_file would be stored while it waited for the OK, and so would an install command's
# packages, while the install hook that sent them waits seconds at most.
NO_ASK = frozenset({"get_approvals", "check_file", "check_packages"})
ALL_TOOLS = frozenset(TOOLS)


def group_of(name: str) -> str | None:
    tool = TOOLS.get(name)
    return tool.group if tool else None


def current_names(tools: Iterable[str] | None) -> set[str]:
    """A tool pick in today's names: old names become the tool that replaced them."""
    return {RENAMED.get(t, t) for t in tools or []}


def current_modes(modes: Mapping[str, str] | None) -> dict[str, str]:
    """A stored map in today's names. Two old names for one tool: the more permissive wins."""
    out: dict[str, str] = {}
    for name, mode in (modes or {}).items():
        new = RENAMED.get(name, name)
        if new not in out or _RANK.get(mode, 0) > _RANK.get(out[new], 0):
            out[new] = mode
    return out


def preset_modes(scope: str) -> dict[str, Mode]:
    """Every tool's mode under a preset (Block for every tool under an unknown one)."""
    if scope == "checks":
        return {n: "allow" if n in CHECK_TOOLS else "block" for n in TOOLS}
    others: Mode = "ask" if scope == "careful" else "allow" if scope == "full" else "block"
    reads: Mode = "allow" if scope in PRESETS else "block"
    return {n: reads if n in READ_TOOLS else others for n in TOOLS}


def modes_of(scope: str, modes: Mapping[str, str] | None) -> dict[str, Mode]:
    """Every catalogue tool's mode for a token now. Deny by default: an unknown scope, a tool
    missing from a custom map and an unknown mode are all Block."""
    if scope in PRESETS:
        return preset_modes(scope)
    if scope != "custom":
        return dict.fromkeys(TOOLS, "block")
    stored = current_modes(modes)
    return {
        n: cast(Mode, m) if (m := stored.get(n)) in MODES and not _asks_no_ask(n, m) else "block"
        for n in TOOLS
    }


def _asks_no_ask(name: str, mode: object) -> bool:
    """Ask first on a tool that is Allow or Block only: never honoured, so it counts as Block."""
    return name in NO_ASK and mode == "ask"


def capped_tools(scope: str, modes: Mapping[str, str] | None, is_admin: bool) -> set[str]:
    """The tools this token's modes would let through (Allow or Ask first) that its creator's role
    doesn't: empty for an admin's token."""
    if is_admin:
        return set()
    return tools_with(scope, modes, "allow", "ask") & ADMIN_TOOLS


def tools_with(scope: str, modes: Mapping[str, str] | None, *want: Mode) -> set[str]:
    return {n for n, m in modes_of(scope, modes).items() if m in want}


def allowed_tools(scope: str, modes: Mapping[str, str] | None) -> set[str]:
    """The tools that run right away for this token."""
    return tools_with(scope, modes, "allow")


def normalize(
    scope: str, modes: Mapping[str, str] | None = None, tools: list[str] | None = None
) -> tuple[Scope, dict[str, str] | None]:
    """Check a choice from the dashboard and store it in its simplest form: a custom map that
    equals a preset becomes that preset. `tools` is the short form of a custom map (those Allow,
    the rest Block). ValueError for unknown tools, modes or scopes."""
    if scope not in SCOPES:
        raise ValueError(f"unknown access {scope!r}")
    if scope != "custom":
        return cast(Scope, scope), None
    raw = dict(modes) if modes is not None else dict.fromkeys(tools or [], "allow")
    bad = sorted({str(m) for m in raw.values()} - set(MODES))
    if bad:
        raise ValueError(f"unknown modes {', '.join(bad)}: use allow, ask or block")
    picked = current_modes(raw)
    unknown = sorted(set(picked) - ALL_TOOLS)
    if unknown:
        raise ValueError(f"these aren't MCP tools (or never run over MCP): {', '.join(unknown)}")
    no_ask = sorted(n for n in NO_ASK if picked.get(n) == "ask")
    if no_ask:
        raise ValueError(f"these can only be allow or block: {', '.join(no_ask)}")
    full: dict[str, str] = {n: picked.get(n, "block") for n in TOOLS}
    for preset in PRESETS:
        if full == preset_modes(preset):
            return preset, None
    return "custom", full


def narrow_to_read(
    scope: str, modes: Mapping[str, str] | None
) -> tuple[Scope, dict[str, str] | None]:
    """Block every tool that changes or reaches something (an OAuth refresh asking for less);
    the read tools keep their modes."""
    now = modes_of(scope, modes)
    return normalize("custom", {n: m if n in READ_TOOLS else "block" for n, m in now.items()})


def oauth_scopes(scope: str, modes: Mapping[str, str] | None) -> list[str]:
    """The OAuth scope strings a token carries: "read" always (the MCP endpoint needs it), and
    "full" when it may use (or ask to use) any tool beyond reading."""
    beyond = tools_with(scope, modes, "allow", "ask") - READ_TOOLS
    return ["read", "full"] if beyond else ["read"]


def summary(scope: str, modes: Mapping[str, str] | None) -> str:
    """Plain words for Activity and the token list: "read only", "careful", "custom (7 allowed,
    2 ask first)"."""
    if scope == "full":
        return "full access"
    if scope == "read":
        return "read only"
    if scope == "careful":
        return "careful"
    if scope == "checks":
        return "editor and installs"
    allow = len(tools_with(scope, modes, "allow"))
    ask = len(tools_with(scope, modes, "ask"))
    return f"custom ({allow} allowed, {ask} ask first)" if ask else f"custom ({allow} allowed)"


def clean_danger(picked: Iterable[str] | None) -> list[str]:
    """A danger-zone pick in catalogue order, without repeats. ValueError for an unknown one."""
    want = set(picked or [])
    unknown = sorted(want - set(DANGER_IDS))
    if unknown:
        raise ValueError(f"these aren't danger-zone permissions: {', '.join(unknown)}")
    return [d for d in DANGER_IDS if d in want]


def stored_danger(raw: object) -> list[str]:
    """What a token's stored danger column names: the known ids in it, nothing for anything else
    (deny by default)."""
    if not isinstance(raw, list):
        return []
    return [d for d in DANGER_IDS if d in raw]


def danger_summary(danger: Iterable[str]) -> str:
    """Plain words for Activity: "manage apps and servers, set keys and channel secrets"."""
    on = set(danger)
    return ", ".join(DANGER_LABELS[d].lower() for d in DANGER_IDS if d in on) or "none"


def catalogue() -> dict[str, Any]:
    """Everything the dashboard needs to draw the Allow / Ask first / Block choices and the
    reference table of what each preset does."""
    return {
        "groups": [
            {
                "id": g.id,
                "label": g.label,
                "text": g.text,
                "tools": [
                    {"name": n, "label": t.label, "note": t.note, "can_ask": n not in NO_ASK}
                    for n, t in TOOLS.items()
                    if t.group == g.id
                ],
            }
            for g in GROUPS
        ],
        "presets": [
            {"id": p.id, "label": p.label, "text": p.text, "modes": preset_modes(p.id)}
            for p in PRESET_INFO
        ],
        "read_tools": sorted(READ_TOOLS),
        "never": NEVER,
        "danger": [
            {"id": d.id, "label": d.label, "text": d.text, "tools": list(d.tools)} for d in DANGER
        ],
        "danger_max_days": DANGER_MAX_DAYS,
        "danger_default_days": DANGER_DEFAULT_DAYS,
        "admin_tools": sorted(ADMIN_TOOLS),
        "admin_parts": dict(ADMIN_PARTS),
    }
