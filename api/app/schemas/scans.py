"""Shapes for scans, check results and events.

Uses: pydantic, core.checks, core.scan_notes. Used by: app.routes.scans, app.routes.events,
app.routes.apps (results).
"""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, computed_field

from core.checks import is_commit_code_scan
from core.scan_notes import result_notes


class ScanCreate(BaseModel):
    app_id: int
    kind: str = "full"
    # The checks picked in the New scan pop-up; when set, `kind` is ignored.
    kinds: list[str] | None = None
    # Per-check options (keyed by check kind), e.g. {"zap_full": {"strength": "high"}}.
    options: dict[str, dict[str, Any]] | None = None


class ScanRename(BaseModel):
    # Empty clears the name.
    label: str = Field(max_length=120)


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    app_id: int
    app_name: str = ""
    kind: str
    trigger: str
    # The person who started it (or whose MCP token did); None for schedules and commits.
    started_by: int | None = None
    status: str
    progress: str
    error: str
    summary: dict[str, Any]
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    # The name a person gave it (Rename), else None.
    label: str | None = None
    # Queued only: its place in the queue (1 = next) and a rough wait until it is done, in
    # seconds, from recent runs of the same checks (None: no history to go on). See
    # app.services.queue_eta.
    queue_position: int | None = None
    eta_seconds: int | None = None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def commit_code_scan(self) -> bool:
        """Started by a commit and ran only the code scan: the other groups weren't part of it."""
        return is_commit_code_scan(self.trigger, self.summary.get("kinds"))


class ScanJobOut(BaseModel):
    kind: str
    label: str
    status: str
    attempts: int
    last_error: str
    created_at: datetime
    # When the worker picked it up (None while queued); the report's Run details time it from here.
    started_at: datetime | None = None
    finished_at: datetime | None


class ScanDetail(ScanOut):
    jobs: list[ScanJobOut] = []


class CheckResultOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    source: str
    data: dict[str, Any]
    at: datetime
    scan_id: int | None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def notes(self) -> list[str]:
        """What the check could not read, one plain sentence each (core.scan_notes); [] when it
        read everything. Worked out from data, so results stored before this field have it."""
        return result_notes(self.source, self.data)


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    at: datetime
    app_id: int | None
    # The app's name when the event was logged; with app_id null, that app was deleted since.
    app_name: str = ""
    kind: str
    message: str
    actor: str
    # The person who did it (logged in, or whose MCP token acted), by the name they have now or
    # "User <id>", never an email. user_id is null once their account is removed. Both empty for
    # SecFlash itself.
    user_id: int | None = None
    user_name: str = ""
    data: dict[str, Any]
