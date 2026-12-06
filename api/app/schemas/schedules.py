"""Shapes for the Schedules page. Minutes: 0 is off.

Uses: pydantic. Used by: app.routes.schedules.
"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class ScheduleOption(BaseModel):
    minutes: int
    label: str


class ScheduleCheck(BaseModel):
    key: str
    group: Literal["checks", "hosting"]
    label: str
    what: str
    minutes: int
    default_minutes: int
    min_minutes: int
    max_minutes: int
    can_turn_off: bool
    # What stops when it's off, in plain words.
    off_note: str
    every: str
    last_at: datetime | None
    next_at: datetime | None
    # Why it can't run yet ("Not connected.").
    note: str
    options: list[ScheduleOption]


class ScheduleUptime(BaseModel):
    kind: Literal["app", "server"]
    id: int
    name: str
    host: str
    minutes: int
    default_minutes: int
    min_minutes: int
    max_minutes: int
    every: str
    note: str
    href: str
    options: list[ScheduleOption]


class ScheduleReport(BaseModel):
    """Reports and audits keep their own settings: this row links there."""

    kind: Literal["app", "server"]
    id: int
    name: str
    every: str
    last_at: datetime | None
    next_at: datetime | None
    note: str
    href: str


class ScheduleDigest(BaseModel):
    every: str
    next_at: datetime | None
    href: str


class ScheduleFollowUp(BaseModel):
    """The timed test alert, the repeat of an unopened critical alert, the reminder for an open
    issue; this row links to where each is set."""

    key: Literal["test", "repeat", "reminder"]
    name: str
    every: str
    last_at: datetime | None
    next_at: datetime | None
    href: str


class ScheduleManual(BaseModel):
    """An attack-style check: no timing to pick, ever."""

    kind: str
    label: str
    why: str


class ScheduleBoard(BaseModel):
    checks: list[ScheduleCheck]
    uptime: list[ScheduleUptime]
    reports: list[ScheduleReport]
    digest: ScheduleDigest
    follow_ups: list[ScheduleFollowUp]
    manual: list[ScheduleManual]
    quiet_hours: str


class ScheduleIn(BaseModel):
    # Minutes between runs, 0 for off; null goes back to the default. Required, so an empty body
    # can't reset anything.
    minutes: int | None = Field(ge=0, le=100_000)
