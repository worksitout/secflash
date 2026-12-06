"""Shape of an app's timeline: one list per lane (score, deploys and pushes, changes, issues,
outages) over the same range, and which lanes had a source to read.

Uses: pydantic. Used by: app.routes.trends.
"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel


class ScorePoint(BaseModel):
    scan_id: int
    at: datetime
    overall: int


class DeployMark(BaseModel):
    # The report the deploy hook call or the commit started.
    scan_id: int
    at: datetime
    kind: Literal["deploy", "push"]


class ChangeMark(BaseModel):
    id: int
    at: datetime
    # dns, certificate, headers or scripts.
    part: str
    severity: str
    title: str


class IssueMark(BaseModel):
    finding_id: int
    at: datetime
    kind: Literal["opened", "fixed"]
    severity: str
    title: str
    code: str


class Outage(BaseModel):
    start: datetime
    end: datetime
    # Still down: `end` is now.
    ongoing: bool


class Timeline(BaseModel):
    days: int
    since: datetime
    until: datetime
    # The first point may lie before `since`: the score the range starts with.
    scores: list[ScorePoint]
    deploys: list[DeployMark]
    changes: list[ChangeMark]
    issues: list[IssueMark]
    outages: list[Outage]
    # False: the hourly look for changes hasn't run for this app.
    changes_checked: bool
    # False: Gatus couldn't be read or doesn't watch this app.
    uptime_checked: bool
    # Lanes that hold only their newest marks.
    cut: list[str]
