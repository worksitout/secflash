"""Shapes for Settings → Trash.

Uses: pydantic. Used by: app.routes.trash.
"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel


class TrashItemOut(BaseModel):
    kind: Literal["app", "project", "report"]
    id: int
    name: str
    # What else belongs to the row: an app's address, a project's apps, a report's app.
    note: str
    deleted_at: datetime
    deleted_by: int | None
    deleted_by_name: str
    # When the daily cleanup deletes it for good.
    purge_at: datetime
