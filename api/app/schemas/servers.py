"""Shapes for servers.

Uses: pydantic, core.codes, core.findings. Used by: app.routes (servers, server_watch).
"""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field

from core.codes import resolve
from core.findings import FindingIn


class ServerCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    host: str = Field(min_length=1, max_length=255)
    ssh_port: int = Field(default=22, ge=1, le=65535)


class ServerUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    ssh_port: int | None = Field(default=None, ge=1, le=65535)
    schedule_hours: int | None = Field(
        default=None, ge=0, le=24 * 30, description="Hours between scheduled audits; 0 is off"
    )


class ServerOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    host: str
    ssh_port: int
    is_local: bool
    schedule_hours: int
    created_at: datetime
    last_audit_at: datetime | None
    health: dict[str, Any]
    health_at: datetime | None


class AuditFinding(FindingIn):
    """A server finding as the API sends it: as the audit wrote it, with its SF code."""

    @computed_field  # type: ignore[prop-decorator]
    @property
    def code(self) -> str:
        """The SecFlash code of this kind of finding (core.codes)."""
        return resolve(self.check_id, self.category).code


class ServerAuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    server_id: int
    kind: str
    status: str
    error: str
    findings: list[AuditFinding]
    # What people marked as expected, apart from findings (app.services.expected_items).
    expected: list[AuditFinding] = []
    data: dict[str, Any]
    created_at: datetime
    finished_at: datetime | None


class ProtectionStep(BaseModel):
    label: str
    cmd: str


class ProtectionOut(BaseModel):
    """One protection or harden step on one server, with its last Verify."""

    id: str
    kind: Literal["protection", "harden"]
    name: str
    what: str
    ram: str
    checks: str = Field(description='How Verify looks: "inside", "outside", both, or ""')
    verifiable: bool
    steps: list[ProtectionStep]
    test_steps: list[ProtectionStep] = Field(
        default_factory=list, description="How to test it by hand (backups: a restore test)"
    )
    docs: str
    alternative_to: str = Field(
        default="", description="The item this replaces (one of them is enough), or empty"
    )
    status: Literal["on", "off", "unknown", "not_applicable", "unavailable", "not_used"]
    detail: str
    evidence: dict[str, Any]
    verified_at: datetime | None
    verifying: bool


class VerifyIn(BaseModel):
    ids: list[str] | None = Field(
        default=None, max_length=20, description="Items to verify; none means all on this server"
    )


class UpdatesWatch(BaseModel):
    """What the last look of the updates watch saw on the box SecFlash runs on."""

    auto: str = Field(description="Automatic security updates: on, off or unknown")
    last_run_at: datetime | None = Field(description="apt's last good unattended-upgrade run")
    last_run_stale: bool
    pending_readable: bool
    pending_note: str = Field(description="Why waiting updates can't be read, when they can't")
    waiting: int = Field(description="Security updates waiting to be installed")
    packages: list[str]
    oldest_since: datetime | None = Field(description="When the oldest was first seen waiting")
    waiting_too_long: bool
    reboot_needed: bool
    reboot_since: datetime | None
    reboot_too_long: bool


class BackupAlertChoice(BaseModel):
    hours: int
    label: str


class BackupWatch(BaseModel):
    last_ok: datetime | None = Field(description="When the last good backup finished")
    known: bool = Field(description="False on a box that never had a backup: nothing to show")
    old: bool
    missing: bool
    alert_hours: int = Field(description="Alert when the last good backup is older; 0 is off")
    choices: list[BackupAlertChoice]


class RestoreTest(BaseModel):
    at: datetime
    user_id: int | None


class ImageNotice(BaseModel):
    image: str
    running: str = Field(description="The tag SecFlash pins; empty when it can't be read")
    newer: str
    new_build: bool = Field(description="The same tag, built again")
    first_seen: datetime


class ServerWatchOut(BaseModel):
    """The updates and backup watch of the box SecFlash runs on."""

    checked_at: datetime | None
    error: str
    timer_off: bool
    updates: UpdatesWatch | None = Field(description="None before the first look")
    backup: BackupWatch
    restore_test: RestoreTest | None
    images: list[ImageNotice]


class BackupAlertIn(BaseModel):
    hours: int = Field(ge=0, le=168, description="24, 36, 48, 72 or 168; 0 is off")
