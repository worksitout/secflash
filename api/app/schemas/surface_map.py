"""Shape of the attack surface map: boxes in five fixed columns, the lines between them, and for
each part of the picture when it was read or that it wasn't checked.

Uses: pydantic. Used by: app.routes.inventory.
"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel

Tone = Literal["", "critical", "warning", "info", "ok", "muted"]


class MapDetail(BaseModel):
    id: str
    title: str
    note: str
    tone: Tone
    finding_id: int | None


class MapNode(BaseModel):
    id: str
    column: Literal["domain", "names", "front", "server", "answers"]
    # domain, name, fold, port, unread, a front kind (proxy, firewall, platform, none, around,
    # unknown) or a place kind (server, machine, hosting, hidden, address, missing).
    kind: str
    title: str
    subtitle: str
    note: str
    # Empty: no dot. muted: not checked.
    tone: Tone
    # Names, addresses and ports are shown in mono.
    mono: bool
    # An empty place a line passes through: no firewall, no proxy, not checked.
    slot: bool
    # The open issue behind the box's tone, the worst one when there are several.
    finding_id: int | None
    # A page about the box (a server's page), or empty.
    link: str
    # Shown when the box is opened: a server's containers, a fold's names.
    details: list[MapDetail]


class MapEdge(BaseModel):
    id: str
    source: str
    target: str
    tone: Literal["neutral", "warning", "critical"]
    style: Literal["solid", "dashed"]


class MapPart(BaseModel):
    id: str
    label: str
    state: Literal["read", "not_checked"]
    # When this part was last read. None when it wasn't.
    as_of: datetime | None
    note: str


class MapCounts(BaseModel):
    names: int
    places: int
    ports: int
    problems: int


class SurfaceMap(BaseModel):
    # False: the attack surface check never ran for this app.
    checked: bool
    domain: str
    as_of: datetime | None
    nodes: list[MapNode]
    edges: list[MapEdge]
    parts: list[MapPart]
    counts: MapCounts
