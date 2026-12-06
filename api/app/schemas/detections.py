"""Shapes of the Detections API: one detection with its code and technique, how the host watch is
doing, and the body of Mark as expected.

Uses: pydantic. Used by: app.routes.detections.
"""

from datetime import datetime

from pydantic import BaseModel


class TechniqueOut(BaseModel):
    # "T1098.004"
    id: str
    name: str
    # Its page on attack.mitre.org.
    url: str


class DetectionOut(BaseModel):
    id: int
    at: datetime
    # Which watch saw it: "host" (files and /proc) or "log" (auth.log, wtmp, btmp).
    watch: str
    server_id: int
    server_name: str
    # Its SF-DET code; the code's guide says why it matters and what to check.
    code: str
    severity: str
    title: str
    # What it was and what it is now, in words.
    detail: str
    # What changed: a file's path, "user fingerprint", "address:port", a login's address.
    item: str
    # new or expected.
    status: str
    techniques: list[TechniqueOut]
    # How sure the signal is on a small Linux box: high, medium or low.
    confidence: str
    # What else looks the same, in one short sentence. Empty when nothing much does.
    confidence_note: str


class UnreadPart(BaseModel):
    # accounts, admin_groups, ssh_keys, sudoers, pam, cron, systemd, preload or ports; from the
    # events look: logins, cpu, sent or outbound, or events when all of it couldn't be had.
    part: str
    why: str


class WatchState(BaseModel):
    running: bool
    # Empty while it runs; else hosted, not_set_up, off, waiting (no look yet) or failed.
    reason: str
    # How often it looks, in words: "every 5 minutes", or "off".
    every: str
    # The first look: changes are detections from then on.
    baseline_at: datetime | None
    checked_at: datetime | None
    # Why the last look got nothing; empty when it read the box.
    error: str
    # What the last look couldn't read. Never counted as a change.
    unread: list[UnreadPart]
    # Detections of the last 7 days that aren't marked as expected.
    new_last_7_days: int


class DetectionList(BaseModel):
    state: WatchState
    items: list[DetectionOut]


class ExpectedBody(BaseModel):
    # False brings it back.
    expected: bool = True
