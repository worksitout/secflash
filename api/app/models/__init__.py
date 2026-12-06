"""All database tables, imported in one place so Alembic and the app see every model.

Uses: app.db.Base. Used by: api/migrations/env.py, app.routes, app.services, worker.
"""

from app import visibility  # noqa: F401  (hides Trash and Archive from every read)
from app.models.alerts import Alert, AlertHold, ChannelRule, IssueReminder
from app.models.apps import App, AppPage
from app.models.auth import (
    Invite,
    LoginAttempt,
    OidcLogin,
    User,
    UserIdentity,
    UserSession,
)
from app.models.cloud import CloudChange, CloudCheck
from app.models.detections import Detection, HostWatch
from app.models.dmarc import DmarcMailbox, DmarcRecord, DmarcReport
from app.models.domain_names import DomainName, WatchedDomain
from app.models.drift import AppChange, AppDrift
from app.models.events import Event, Setting
from app.models.findings import ExpectedItem, Finding, FindingEvent, FindingNote
from app.models.github import GithubIssue
from app.models.heartbeats import Heartbeat
from app.models.jobs import CheckResult, Job, Scan
from app.models.malware import MalwareFolder, MalwareMatch, MalwareWatch
from app.models.mcp import (
    DeviceLogin,
    McpApproval,
    McpOAuthClient,
    McpOAuthRequest,
    McpToken,
)
from app.models.package_health import PackageHealth
from app.models.pins import AppPin
from app.models.projects import Project
from app.models.report_pdfs import ReportPdf
from app.models.reviews import ChangeReview
from app.models.sbom import AppSbom
from app.models.servers import Server, ServerAudit, ServerProtection
from app.models.site_watch import ListedHost, SiteWatch, SiteWatchPage
from app.models.speed import SpeedRun
from app.models.test_accounts import AppTestAccount
from app.models.threats import InventoryItem, PackageLatest, Threat, ThreatFeed, ThreatMatch
from app.models.uploads import Upload, UploadSession

__all__ = [
    "CloudChange",
    "CloudCheck",
    "Alert",
    "AppTestAccount",
    "AlertHold",
    "ChangeReview",
    "ChannelRule",
    "CheckResult",
    "Detection",
    "DeviceLogin",
    "DmarcMailbox",
    "DmarcRecord",
    "DmarcReport",
    "DomainName",
    "Event",
    "ExpectedItem",
    "Finding",
    "FindingEvent",
    "FindingNote",
    "GithubIssue",
    "Heartbeat",
    "HostWatch",
    "InventoryItem",
    "PackageLatest",
    "PackageHealth",
    "Invite",
    "IssueReminder",
    "Job",
    "LoginAttempt",
    "ListedHost",
    "MalwareFolder",
    "MalwareMatch",
    "MalwareWatch",
    "McpApproval",
    "McpOAuthClient",
    "McpOAuthRequest",
    "McpToken",
    "OidcLogin",
    "Project",
    "ReportPdf",
    "Scan",
    "Server",
    "ServerAudit",
    "ServerProtection",
    "SiteWatch",
    "SiteWatchPage",
    "Setting",
    "App",
    "AppChange",
    "AppDrift",
    "AppPage",
    "AppPin",
    "AppSbom",
    "SpeedRun",
    "Threat",
    "ThreatFeed",
    "ThreatMatch",
    "Upload",
    "UploadSession",
    "User",
    "UserIdentity",
    "UserSession",
    "WatchedDomain",
]
