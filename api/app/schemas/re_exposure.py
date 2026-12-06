"""Response shape of an app's RE exposure: score, what an attacker gets, the API calls and routes
its JavaScript reveals, and the fix plan.

Uses: pydantic, app.schemas.inventory (VisitBlock). Used by: app.routes.re_exposure.
"""

from pydantic import BaseModel

from app.schemas.inventory import VisitBlock


class Giveaway(BaseModel):
    key: str
    label: str
    # True: an attacker gets this today. False: checked, not exposed. None: not checked yet.
    exposed: bool | None
    # Why it's None after a check ran (obfuscated files it couldn't read).
    note: str | None = None


class PlanItem(BaseModel):
    id: int
    check_id: str
    severity: str
    weight: int
    title: str
    location: str
    summary: str
    fix: str
    fix_prompt: str


class RevealedEndpoint(BaseModel):
    method: str  # GET, POST... or WS / SSE for WebSocket and EventSource
    url: str  # {x} marks a part built at run time
    file: str


class RevealedRoute(BaseModel):
    path: str
    file: str


class ReExposureOut(BaseModel):
    app_id: int
    score: int | None
    checked: bool
    framework: str | None
    gives_away: list[Giveaway]
    # Scripts too obfuscated to read: what's inside them wasn't checked.
    unreadable_files: list[str] = []
    endpoints: list[RevealedEndpoint] = []
    routes: list[RevealedRoute] = []
    plan: list[PlanItem]
    # Set when the site's firewall blocked the newest look: answers not proven are "couldn't check".
    blocked: VisitBlock | None = None
