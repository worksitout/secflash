"""Shapes for heartbeats on the Monitoring page (app.routes.heartbeats).

Uses: pydantic, app.services.heartbeats (limits). Used by: app.routes.heartbeats.
"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.services.heartbeats import EVERY_MAX, EVERY_MIN, GRACE_MAX, GRACE_MIN


class HeartbeatIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    project_id: int
    app_id: int | None = None
    server_id: int | None = None
    every_minutes: int = Field(ge=EVERY_MIN, le=EVERY_MAX)
    grace_minutes: int = Field(ge=GRACE_MIN, le=GRACE_MAX)
    paused: bool = False


class HeartbeatOut(BaseModel):
    id: int
    name: str
    project_id: int
    project_name: str
    app_id: int | None
    app_name: str
    server_id: int | None
    server_name: str
    every_minutes: int
    grace_minutes: int
    paused: bool
    state: Literal["new", "up", "late", "down", "paused"] = Field(
        description="new: no ping yet (never, or none since it was resumed)"
    )
    reason: Literal["", "missed", "failed", "unfinished"] = Field(
        description="Why it is down: no ping on time, the fail address was called, or a start "
        "had no success within the grace"
    )
    due_at: datetime | None = Field(description="The next ping is due; late after it")
    down_at: datetime | None = Field(description="Down from (or since) this moment")
    last_ping_at: datetime | None
    last_start_at: datetime | None
    last_fail_at: datetime | None
    last_duration_s: float | None = Field(description="From a start ping to the success after it")
    pings: int
    created_at: datetime


class HeartbeatList(BaseModel):
    ping_base: str = Field(description="Every ping address starts with this; the token follows")
    reachable: bool = Field(
        description="False when SECFLASH_BASE_URL is a local or tunnel address that other "
        "machines can't reach"
    )
    heartbeats: list[HeartbeatOut]


class HeartbeatCreated(BaseModel):
    heartbeat: HeartbeatOut
    ping_url: str = Field(description="Shown once: only a hash of its token is kept")
    reachable: bool
