"""MCP tool update_alert_rules: change what one alert channel (email, ntfy, Telegram, webhook)
gets: which apps, which alert kinds, a severity floor, quiet hours and a rate limit, or put it back
to the default (everything, as before rules). get_alerts (settings part) reads the rules. Only the
rule: a channel's address, key or secret is never read or set here. Admins only (the dashboard's
Notifications page is too), so a member's token can't call it. Changes are logged in Activity as
actor "mcp" with the token's name.

Uses: app.mcptools (common, alerts), app.services (channel_rules, alerts, events).
Used by: app.mcp_server.
"""

from typing import Annotated, Any, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field
from sqlalchemy.orm import Session

from app.mcptools.alerts import rule_out_iso
from app.mcptools.common import WRITE, caller, run_db
from app.services import channel_rules as rules
from app.services.alerts import connected_channels
from app.services.events import log_event

Channel = Literal["email", "ntfy", "telegram", "webhook"]


def rule_view(db: Session, channel: str) -> dict[str, Any]:
    """A channel's rule for MCP: the rule, whether the channel is connected and how many alerts
    it holds back. Times are ISO strings; never an address or secret."""
    out = rule_out_iso(db, channel)
    out["connected"] = connected_channels(db)[channel]
    out["held"] = rules.held_counts(db).get(channel, 0)
    return out


def register(mcp: MCPServer) -> None:
    @mcp.tool(
        title="Update alert rules",
        description="Change one alert channel's rule (read them with get_alerts, settings "
        "part). Fields left out stay as they are. apps: 'all' or app ids (alerts not about one "
        "app always pass). kinds: 'all' (every kind that is on) or a list of kinds. "
        "min_severity: 'any', 'medium' or 'critical' (alerts without a severity always pass). "
        "Quiet hours: quiet_start and quiet_end as HH:MM, 24-hour, in quiet_time_zone (an IANA "
        "name; default the server's); quiet_off removes them. Alerts in quiet hours are held "
        "and sent as one message when they end. rate_limit_minutes: at most one message per "
        "that many minutes, extra alerts bundled into one message when the window ends; 0 is "
        f"off. {rules.ALWAYS_NOW_TEXT} reset: back to the default (every alert, right away). "
        "Never sets a channel's address or key.",
        annotations=WRITE,
    )
    async def update_alert_rules(
        channel: Annotated[Channel, Field(description="The channel whose rule changes.")],
        apps: Annotated[
            list[int] | Literal["all"] | None, Field(description="'all' or app ids.")
        ] = None,
        kinds: Annotated[
            list[str] | Literal["all"] | None, Field(description="'all' or alert kinds.")
        ] = None,
        min_severity: Annotated[
            Literal["any", "medium", "critical"] | None,
            Field(description="The lowest severity sent."),
        ] = None,
        quiet_start: Annotated[str | None, Field(description="HH:MM, 24-hour.")] = None,
        quiet_end: Annotated[str | None, Field(description="HH:MM, 24-hour.")] = None,
        quiet_time_zone: Annotated[
            str | None, Field(description="IANA time zone, e.g. Europe/Zagreb.")
        ] = None,
        quiet_off: Annotated[bool, Field(description="Remove the quiet hours.")] = False,
        rate_limit_minutes: Annotated[
            int | None, Field(description=f"0 (off) to {rules.MAX_RATE_MINUTES}.")
        ] = None,
        reset: Annotated[bool, Field(description="Back to the default rule.")] = False,
    ) -> dict[str, Any]:
        token_id, name = caller()
        quiet = quiet_start is not None or quiet_end is not None or quiet_time_zone is not None
        others = [apps, kinds, min_severity, rate_limit_minutes]
        if reset and (quiet or quiet_off or any(v is not None for v in others)):
            raise ToolError("Give reset alone, or the fields to change.")
        if quiet and quiet_off:
            raise ToolError("Give quiet hours or quiet_off, not both.")
        if not reset and not quiet and not quiet_off and all(v is None for v in others):
            raise ToolError("Nothing to change: give a field, quiet_off or reset.")

        def q(db: Session) -> dict[str, Any]:
            values = rules.current_values(rules.rule_of(db, channel))
            if reset:
                values = rules.current_values(rules.default_rule(channel))
            if apps is not None:
                values["all_apps"] = apps == "all"
                values["app_ids"] = [] if apps == "all" else list(apps)
            if kinds is not None:
                values["kinds"] = None if kinds == "all" else list(kinds)
            if min_severity is not None:
                values["min_severity"] = None if min_severity == "any" else min_severity
            if quiet_off:
                values.update(quiet_start=None, quiet_end=None, quiet_tz=None)
            if quiet:
                if quiet_start is not None:
                    values["quiet_start"] = quiet_start
                if quiet_end is not None:
                    values["quiet_end"] = quiet_end
                if quiet_time_zone is not None:
                    values["quiet_tz"] = quiet_time_zone
            if rate_limit_minutes is not None:
                values["rate_minutes"] = rate_limit_minutes
            try:
                rule, changed = rules.save_rule(db, channel, values)
            except rules.RuleInvalid as exc:
                raise ToolError(str(exc)) from exc
            if changed:
                log_event(
                    db,
                    "settings_changed",
                    f"Alert rule for {channel} changed over MCP ({name}): {rules.describe(rule)}",
                    actor="mcp",
                    data={"token_id": token_id, "channel": channel},
                )
            return {"rule": rule_view(db, channel), "changed": changed}

        return await run_db(q)
