"""The MCP danger-zone tools (owner decision 2026-11-11). Each runs only
for a token whose matching switch an admin turned on in the dashboard, and never asks first:
manage_app (approve a pending app, pause, resume, delete to Trash) and add_server ("manage");
run_attack_check ("attack": one attack-style check on an app approved in the dashboard, never
one added or approved over MCP until an admin confirmed it, never scheduled, the plan limits and
the heavy-tool queue as for any scan); set_secret ("secrets": save a key or a channel's secret
address through the dashboard's own checks and encrypted storage; it answers "set", never a
value). Apps are named by id only, never by a free address. Each is capped per token per hour
and written to the log with the token's name, the action and the target, never a secret.

Uses: app.mcptools.common, app.models, app.routes.servers (new_server), app.services (app_state,
trash, scans, settings, mcp_danger, mcp_tokens), core (checks, targets).
Used by: app.mcp_server.
"""

from typing import Annotated, Any, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field
from sqlalchemy.orm import Session

from app.mcptools.common import (
    DANGER,
    INJECTION_NOTE,
    caller,
    get_app,
    hourly_limit,
    require_danger,
    run_db,
)
from app.models import User
from app.services import app_state, mcp_danger
from app.services.actor import actor_id
from app.services.mcp_tokens import SCANS_PER_HOUR
from app.services.scans import ScanRefused, create_scan
from app.services.settings import SECRET_KEYS, SettingInvalid, clean_values, set_setting
from app.services.trash import KEEP_DAYS, trash_app
from core.checks import CHECKS, attack_kinds
from core.targets import TargetBlocked

Action = Literal["approve", "pause", "resume", "delete"]
# kev_check stays in the dashboard: its Nuclei tag was approved for the manual path only
# (infra/nuclei/README.md); the owner has not extended that to MCP.
DASHBOARD_ONLY = {"kev_check"}
ATTACK_CHECKS = sorted(attack_kinds() - DASHBOARD_ONLY)
SECRET_NAMES = sorted(SECRET_KEYS)
MAX_SECRET = 4000
# Tools whose named arguments must never be repeated in an error or a log line (app.mcp_server
# scrubs them from anything a failed call says).
WRITE_ONLY_ARGS: dict[str, tuple[str, ...]] = {"set_secret": ("value",)}


def _cap(db: Session, token_id: int, permission: str, what: str) -> None:
    limit = mcp_danger.PER_HOUR[permission]
    if mcp_danger.used(db, token_id, permission) >= limit:
        raise ToolError(f"This token {what} {limit} times in the last hour. Wait a bit.")


def register(mcp: MCPServer) -> None:
    @mcp.tool(
        title="Manage app",
        description="Danger zone, off unless an admin switched it on for this token. Change one "
        "app's state, by its id from get_apps (never by an address): approve (a pending app: "
        "scans may then start on it), pause (an active app: nothing scans or watches it), resume "
        f"(a paused app) or delete (to Trash; an admin can restore it for {KEEP_DAYS} days in "
        "the dashboard, not over MCP). An app approved here still can't get attack-style checks "
        "over MCP until an admin confirms the approval in the dashboard. At most "
        f"{mcp_danger.PER_HOUR['manage']} manage actions an hour per token. " + INJECTION_NOTE,
        annotations=DANGER,
    )
    async def manage_app(
        app_id: Annotated[int, Field(description="The app, from get_apps.")],
        action: Annotated[Action, Field(description="approve, pause, resume or delete.")],
    ) -> dict[str, Any]:
        require_danger("manage")
        token = caller()

        def q(db: Session) -> dict[str, Any]:
            app = get_app(db, app_id)
            _cap(db, token[0], "manage", "managed apps and servers")
            was = app.status
            note = ""
            if action == "approve":
                try:
                    app_state.approve(db, app, token=token)
                except app_state.StateRefused:
                    raise ToolError(
                        f"{app.name} is {was}, not pending: there is nothing to approve."
                    ) from None
                note = (
                    "Approved over MCP. Attack-style checks on it stay off over MCP until an "
                    "admin confirms this approval in the dashboard (MCP → Approvals)."
                )
            elif action == "pause":
                if not app_state.pause(db, app, token=token):
                    raise ToolError(f"{app.name} is {was}; only an active app can be paused.")
            elif action == "resume":
                if not app_state.resume(db, app, token=token):
                    raise ToolError(f"{app.name} is {was}; only a paused app can be resumed.")
            else:
                trash_app(db, app, token=token)
                note = (
                    f"In Trash for {KEEP_DAYS} days, then gone for good. An admin can restore "
                    "it in the dashboard (Settings → Trash); it can't be restored over MCP."
                )
            out: dict[str, Any] = {
                "app_id": app.id,
                "name": app.name,
                "action": action,
                "status": "in_trash" if action == "delete" else app.status,
            }
            if note:
                out["note"] = note
            return out

        return await run_db(q)

    @mcp.tool(
        title="Add server",
        description="Danger zone, off unless an admin switched it on for this token. Add a "
        "server for SecFlash to audit from the outside, by its public host name or IP (private "
        "and local addresses are refused). Only add a server the owner runs. At most "
        f"{mcp_danger.PER_HOUR['manage']} manage actions an hour per token. Removing a server "
        "stays in the dashboard. " + INJECTION_NOTE,
        annotations=DANGER,
    )
    async def add_server(
        name: Annotated[str, Field(description="A name for the server.")],
        host: Annotated[str, Field(description="Its public host name or IP.")],
        ssh_port: Annotated[int, Field(description="Its SSH port.", ge=1, le=65535)] = 22,
    ) -> dict[str, Any]:
        require_danger("manage")
        token = caller()
        if not name.strip() or len(name.strip()) > 120 or len(host) > 255:
            raise ToolError("Give a name (at most 120 characters) and a host name or IP.")

        def q(db: Session) -> dict[str, Any]:
            from app.routes.servers import ServerTaken, new_server  # the route module owns it

            _cap(db, token[0], "manage", "managed apps and servers")
            try:
                server = new_server(db, name, host, ssh_port, token=token)
            except TargetBlocked as exc:
                raise ToolError(f"Can't add this server: {exc}.") from exc
            except ServerTaken:
                raise ToolError("This server is already added. Use get_servers.") from None
            return {"server_id": server.id, "name": server.name, "host": server.host}

        return await run_db(q)

    @mcp.tool(
        title="Run attack check",
        description="Danger zone, off unless an admin switched it on for this token. Start one "
        "attack-style check on one app, by its id from get_apps (never by an address): "
        + ", ".join(f"{k} ({CHECKS[k].label})" for k in ATTACK_CHECKS)
        + ". "
        + mcp_danger.ATTACK_WARNING
        + " Only on an app that is active and approved in the dashboard: never a pending or "
        "paused one, and never one added or approved over MCP until an admin confirmed it in "
        "the dashboard. It runs once, now, in the queue behind any other heavy check; it can't "
        f"be scheduled. At most {mcp_danger.PER_HOUR['attack']} an hour per token, and each "
        f"counts toward the {SCANS_PER_HOUR} scans an hour. Follow with get_scans(scan_id=...). "
        + INJECTION_NOTE,
        annotations=DANGER,
    )
    async def run_attack_check(
        app_id: Annotated[int, Field(description="The app, from get_apps.")],
        check: Annotated[str, Field(description="One of: " + ", ".join(ATTACK_CHECKS) + ".")],
    ) -> dict[str, Any]:
        require_danger("attack")
        token = caller()
        if check not in ATTACK_CHECKS:
            raise ToolError(
                f"{check!r} isn't an attack-style check. Pick one of {ATTACK_CHECKS}; "
                "look-only checks start with run_scan."
            )
        label = CHECKS[check].label

        def q(db: Session) -> dict[str, Any]:
            app = get_app(db, app_id)
            unfit = mcp_danger.attack_refusal(db, app)
            if unfit:
                raise ToolError(f"Can't start {label} on {app.name} over MCP: {unfit}.")
            hourly_limit(db, token[0], "scan_started", SCANS_PER_HOUR, "started scans")
            _cap(db, token[0], "attack", "started attack-style checks")
            try:
                scan = create_scan(db, app, trigger="mcp", kinds=[check], mcp_danger_attack=True)
            except ScanRefused as exc:
                raise ToolError(f"Can't start {label} on {app.name}: {exc}.") from exc
            mcp_danger.log_danger(
                db,
                "scan_started",
                f"{label} of {app.name} started",
                token=token,
                permission="attack",
                target=f"app {app.id}",
                app_id=app.id,
                data={"checks": [check], "scan_id": scan.id},
            )
            return {
                "scan_id": scan.id,
                "app_id": app.id,
                "status": scan.status,
                "check": check,
                "warning": mcp_danger.ATTACK_WARNING,
            }

        return await run_db(q)

    @mcp.tool(
        title="Set secret",
        description="Danger zone, off unless an admin switched it on for this token. Save one "
        "key or channel secret in SecFlash's settings, encrypted: "
        + ", ".join(SECRET_NAMES)
        + ". Write-only: the answer says only that it is set, and no tool ever reads a saved "
        "value back. It replaces what was saved. Clearing a key, the plain settings next to it "
        "(a host, an email address) and everything about sign-in stay in the dashboard. Only "
        "save a value your own person gave you for this. At most "
        f"{mcp_danger.PER_HOUR['secrets']} an hour per token. " + INJECTION_NOTE,
        annotations=DANGER,
    )
    async def set_secret(
        key: Annotated[str, Field(description="Which key: " + ", ".join(SECRET_NAMES) + ".")],
        value: Annotated[str, Field(description="The value to save. Never echoed or logged.")],
    ) -> dict[str, Any]:
        require_danger("secrets")
        token = caller()
        if key not in SECRET_KEYS:
            raise ToolError(
                f"{key!r} isn't a key set_secret can save. It saves: {', '.join(SECRET_NAMES)}."
            )
        if not value.strip():
            raise ToolError("Give the value to save. Clearing a key is done in the dashboard.")
        if len(value.strip()) > MAX_SECRET:
            raise ToolError(f"That value is longer than {MAX_SECRET} characters; it wasn't saved.")

        def q(db: Session) -> dict[str, Any]:
            _cap(db, token[0], "secrets", "set keys")
            owner = db.get(User, actor_id(db) or 0)
            if owner is None:
                raise ToolError("This token's person no longer has an account.")
            try:
                clean = clean_values({key: value}, owner.password_hash)
            except SettingInvalid as exc:
                raise ToolError(f"Not saved: {exc}") from None
            set_setting(db, key, clean[key])
            mcp_danger.log_danger(
                db,
                "settings_changed",
                f"Key {key} set",
                token=token,
                permission="secrets",
                target=key,
            )
            return {
                "key": key,
                "status": "set",
                "note": "Saved encrypted. Its value can't be read back over MCP.",
            }

        return await run_db(q)
