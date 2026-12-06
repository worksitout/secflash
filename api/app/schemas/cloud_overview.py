"""Shapes of the Cloud page's one read: the four groups (setup files in the repo, containers,
account settings, servers), each with its state, how many things to fix, when it was last read
and its rows.

Uses: pydantic, app.schemas.findings. Used by: app.routes.cloud, app.services.cloud_overview.
"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel

from app.schemas.findings import FindingOut

# issues: something to fix. clear: read, nothing to fix. not_checked: there is something to read
# and it couldn't be. nothing: nothing of this kind exists (no Dockerfile, no server).
GroupState = Literal["issues", "clear", "not_checked", "nothing"]


class GroupHead(BaseModel):
    state: GroupState
    # Open critical and medium items; "good to know" ones are listed, not counted.
    to_fix: int = 0
    read_at: datetime | None = None
    # The one line a group with nothing to show collapses to.
    note: str = ""
    # What couldn't be checked, one plain line each.
    unchecked: list[str] = []


class HostingCron(BaseModel):
    path: str
    # The cron text from the file ("0 5 * * *"); empty when the file gave none.
    schedule: str = ""
    # The route's file in the repo; None when it wasn't found.
    file: str | None = None
    # checked: reads a secret from the request. open: no sign of one. unknown: couldn't tell.
    state: Literal["checked", "open", "unknown"] = "unknown"


class HostingFile(BaseModel):
    app_id: int
    app_name: str
    file: str
    host: str
    # The security headers the file sets; None for a host whose file can't set headers.
    headers: list[str] | None = None
    # vercel.json only: its scheduled jobs.
    crons: list[HostingCron] = []


class SetupPart(GroupHead):
    id: Literal["workflows", "hosting", "infrastructure"]
    name: str
    issues: list[FindingOut] = []
    # Hosting config only: the files read.
    files: list[HostingFile] = []


class SetupFilesGroup(GroupHead):
    parts: list[SetupPart] = []


class ImageAdvisory(BaseModel):
    id: str
    severity: str
    title: str = ""
    fixed_version: str = ""
    link: str = ""
    exploited: bool = False


class ImagePackage(BaseModel):
    name: str
    version: str
    # A library baked into the image: what kind it is (Node.js, Python, Go program, Java, Ruby)
    # and where in the image it sits. Both empty for an operating system package.
    kind: str = ""
    path: str = ""
    # Empty when its holes are fixed in different versions.
    fixed_version: str = ""
    severity: str
    advisories: int
    exploited: int = 0
    top: list[ImageAdvisory] = []


class NewerImage(BaseModel):
    """A newer tag of a base image that was read too and has fewer holes."""

    image: str
    os: str = ""
    advisories: int = 0
    packages: int = 0
    # How many fewer holes than the image in use.
    fewer: int = 0
    exploited: int = 0


class BaseImage(BaseModel):
    app_id: int
    app_name: str
    image: str
    file: str
    line: int = 0
    # "final stage", or which earlier stage the final one is built on.
    stage: str = ""
    # scanned: read. refused: not asked for. failed: asked for and not read. skipped: over the cap.
    state: Literal["scanned", "refused", "failed", "skipped"]
    reason: str = ""
    os: str = ""
    end_of_life: bool = False
    packages: int = 0
    advisories: int = 0
    exploited: int = 0
    # The worst hole's severity: critical, high, medium, low, or "" when there is none.
    severity: str = ""
    counts: dict[str, int] = {}
    top: list[ImagePackage] = []
    # Newer tags with fewer holes, the fewest first. Empty when none was read or none has fewer.
    newer: list[NewerImage] = []
    # Its open issue (SF-CLD-911), when it has holes.
    issue_id: int | None = None


class ContainersGroup(GroupHead):
    # Dockerfiles and compose files read, over every app.
    files: int = 0
    issues: list[FindingOut] = []
    images: list[BaseImage] = []


class AccountRow(BaseModel):
    provider: str
    name: str
    connected: bool
    status: str | None = None
    to_fix: int = 0
    checked_at: datetime | None = None


class AccountsGroup(GroupHead):
    providers: list[AccountRow] = []


class ServerRow(BaseModel):
    id: int
    name: str
    host: str
    is_local: bool
    # The newest audit's status (queued, running, done, failed); None when never audited.
    status: str | None = None
    audited_at: datetime | None = None
    to_fix: int = 0
    protections_on: int = 0
    protections_off: int = 0
    # None when the audit couldn't look inside the server.
    packages_to_update: int | None = None
    reboot_needed: bool | None = None


class ServersGroup(GroupHead):
    servers: list[ServerRow] = []


class CloudOverview(BaseModel):
    setup_files: SetupFilesGroup
    containers: ContainersGroup
    accounts: AccountsGroup
    servers: ServersGroup
