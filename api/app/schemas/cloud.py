"""Shapes of the Cloud page's import: the addresses an admin ticked under Find your apps, and what
became of each.

Uses: pydantic. Used by: app.routes.cloud.
"""

from pydantic import BaseModel, Field

MAX_PICKS = 50


class FoundPick(BaseModel):
    # The provider whose check listed it, and the address exactly as listed.
    provider: str = Field(max_length=32)
    address: str = Field(max_length=300)


class FoundImport(BaseModel):
    items: list[FoundPick] = Field(min_length=1, max_length=MAX_PICKS)
    project_id: int | None = Field(default=None, description="Empty: the first project")


class FoundImported(BaseModel):
    provider: str
    address: str
    # The new app; None when it wasn't added.
    app_id: int | None
    # Why it wasn't added; empty when it was.
    error: str
