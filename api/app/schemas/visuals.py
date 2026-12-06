"""Shapes of an app's Visuals page: the data paths graph (where request data enters, with the
names read there and its route, the file it passes through, the kind of call it reaches, one edge
per path of an open issue), what sits in one
folder of the code, the open issues each report kept between two days, and the files the newest
code scan read per language.

Uses: pydantic. Used by: app.routes.visuals.
"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel

Severity = Literal["critical", "medium", "info"]


class PathEntry(BaseModel):
    id: str
    file: str
    line: int
    # The route when the scan kept one ("/api/login"), else the file's name and the line
    # ("search.ts:31").
    label: str
    # signin, personal, payment, files, addresses, search or other: read from the names, else
    # the route, else the words of the file's path (app.services.visuals.KINDS).
    kind: str
    # What the source reads, by name ("q", "password"), at most 3; empty for scans before
    # 2026-11-20 and where the code gave no name.
    names: list[str] = []
    # The route the data comes in through, when the scan could read it.
    route: str | None = None
    # Issues with a shown path from here.
    issues: int


class PathMiddle(BaseModel):
    id: str
    file: str
    label: str
    # The lines in this file the shown paths pass (at most 10).
    lines: list[int]
    # Other files the paths through here pass on the way (at most 20).
    others: list[str]
    issues: int


class PathSink(BaseModel):
    id: str
    # sql, shell, path, request, redirect, page, loading, template or other.
    group: str
    label: str
    issues: int


class PathEdge(BaseModel):
    id: str
    finding_id: int
    severity: Severity
    title: str
    entry: str
    middle: str
    sink: str
    # "file:line" where the data comes in, and of the call it ends up in.
    start: str
    end: str
    # Files of the steps on the way, in order.
    via: list[str]


class DataPaths(BaseModel):
    # The app has code: a linked repo or an uploaded repo zip.
    has_code: bool
    # When the newest code scan saved its result, if one ever ran.
    scanned_at: datetime | None
    # Paths in all; `shown` of them are listed, worst first.
    total: int
    shown: int
    # Places data enters and files it passes through, over every path (not only the shown).
    entries_total: int
    middles_total: int
    entries: list[PathEntry]
    middles: list[PathMiddle]
    sinks: list[PathSink]
    edges: list[PathEdge]


class FolderBlock(BaseModel):
    # "api/routes", "api/routes/search.py", or for the rest of a folder's files "api/*" ("/" at
    # the top of the repo).
    path: str
    # "routes/" for a folder (it opens), "search.py" for a file, "12 other files" for the rest.
    name: str
    kind: Literal["folder", "file", "rest"]
    # Source files the newest code scan read here, or null where that isn't stored.
    files: int | None
    issues: int
    critical: int
    medium: int
    info: int
    # At most 200, worst first.
    finding_ids: list[int]


class CodeFolders(BaseModel):
    has_code: bool
    scanned_at: datetime | None
    # The folder shown ("" for the top of the repo).
    path: str
    # What a block's size counts: files read, or open issues where file counts aren't stored.
    size_by: Literal["files", "issues"]
    # Open issues in this folder that name a file.
    total: int
    blocks: list[FolderBlock]


class OpenPoint(BaseModel):
    scan_id: int
    at: datetime
    critical: int
    medium: int
    info: int


class OpenIssuePoints(BaseModel):
    # The first and last report that kept its open counts, in all time.
    first_at: datetime | None
    last_at: datetime | None
    # Reports in the time frame; `points` holds the newest 200 of them.
    total: int
    points: list[OpenPoint]


class LanguageRead(BaseModel):
    lang: str
    # As a person names it ("JavaScript/TypeScript").
    name: str
    files: int
    # Its share of the files read, in percent, one decimal.
    share: float
    # The tools that read it in that scan ("ESLint", "Opengrep", "SecFlash rules").
    read_by: list[str]


class CodeRead(BaseModel):
    has_code: bool
    scanned_at: datetime | None
    # Source files the newest code scan read, all languages together.
    total: int
    languages: list[LanguageRead]
