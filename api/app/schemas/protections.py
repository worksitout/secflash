"""Shapes of the Protections page's read: the categories and every tool with its card and pop-up
text, steps, links and state. A tool whose state isn't known carries state null.

Uses: pydantic. Used by: app.routes.protections.
"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class ProtectionCategoryOut(BaseModel):
    id: str
    name: str
    protects: Literal["site", "server", "repo", "domain", ""] = Field(
        description="What it protects, for the For filter; empty: everything"
    )


class ProtectionToolStep(BaseModel):
    label: str
    cmd: str = Field(description="The command to copy; empty for a step that is only words")


class ProtectionToolLink(BaseModel):
    label: str
    url: str


class ProtectionToolRef(BaseModel):
    id: str
    name: str


class ProtectionToolPart(BaseModel):
    """One app or repo behind a rolled-up state."""

    name: str
    state: Literal["on", "off", "attention"]


class ProtectionToolOut(BaseModel):
    id: str
    category: str
    name: str
    by: str = Field(description="One short line: what it is")
    sentence: str = Field(description="One sentence: what it does")
    what: str
    cost: Literal["free", "tier", "paid"]
    memory: str = Field(description="Only where it matters on a small server, else empty")
    steps: list[ProtectionToolStep]
    account: ProtectionToolLink | None = Field(
        description="The provider's sign-up page, when one is needed"
    )
    link: ProtectionToolLink
    after: str = Field(description="What SecFlash does once it is on; empty when nothing")
    alternative: ProtectionToolRef | None
    logo: str = Field(description="A name in the web app's logo table, or empty")
    icon: str = Field(description="The kind whose icon shows when there is no logo")
    state: Literal["on", "off", "attention"] | None = Field(
        description="null: not known, so the page shows no state"
    )
    state_label: str = Field(description='"On", "Off", "Needs attention" or "On for 2 of 3 apps"')
    detail: str
    parts: list[ProtectionToolPart]
    checked_at: datetime | None
    checkable: bool = Field(description="Check now can refresh the state")
    checking: bool


class ProtectionsPage(BaseModel):
    categories: list[ProtectionCategoryOut]
    tools: list[ProtectionToolOut]
