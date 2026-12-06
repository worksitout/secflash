"""Shapes of the DMARC reports: the report mailbox (the password is write-only: the answer only
says whether one is saved) and what the Email and domain page shows.
Uses: pydantic. Used by: app.routes.dmarc.
"""

from pydantic import BaseModel, Field


class DmarcMailboxIn(BaseModel):
    host: str = Field(max_length=255)
    port: int = Field(default=993, ge=1, le=65535)
    username: str = Field(max_length=255)
    password: str | None = Field(
        default=None, max_length=1024, description="Write-only; kept when left out"
    )
    folder: str = Field(default="INBOX", max_length=200)
    every_hours: int = Field(default=1, description="0 (off), 1, 6 or 24")
    move_done: bool = False
    alert_unknown: bool = True


class DmarcMailboxOut(BaseModel):
    host: str
    port: int
    username: str
    password_set: bool
    folder: str
    every_hours: int
    move_done: bool
    alert_unknown: bool
    read_at: str | None = None
    read_status: str | None = None
    read_error: str = ""
    read_new: int = 0
    test_status: str | None = None
    test_at: str | None = None
    test_message: str = ""


class DmarcMailboxState(BaseModel):
    """The mailbox as the results page names it: no user name, no password."""

    host: str
    folder: str
    read_at: str | None = None
    read_status: str | None = None
    read_error: str = ""


class DmarcDay(BaseModel):
    day: str
    passed: int
    failed: int


class DmarcSender(BaseModel):
    name: str  # the service or the host's domain; "" for an unknown sender
    known: bool
    service: bool  # a service SecFlash knows by name
    where: str  # a host domain, an address or a network
    addresses: int
    country: str
    messages: int
    passed: int
    spf_aligned: int
    dkim_aligned: int
    failed: int
    forwarded: int
    quarantined: int
    rejected: int
    delivered: int
    first_failed: str | None = None
    last_failed: str | None = None


class DmarcReporter(BaseModel):
    org: str
    reports: int


class DmarcOut(BaseModel):
    days: int
    domain: str
    mailbox: DmarcMailboxState | None = None
    reports_ever: int
    reports: int
    providers: int
    messages: int
    passed: int
    failed: int
    known: int
    unknown: int
    daily: list[DmarcDay]
    senders: list[DmarcSender]
    reporters: list[DmarcReporter]
