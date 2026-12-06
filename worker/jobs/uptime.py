"""Writes Gatus's config from the apps table, plus a plain TCP check of every other server, the
outside heartbeat and the alert webhook back to the api. The box SecFlash runs on isn't watched:
when it's down, so is Gatus.

Each app has one availability endpoint (app-<id>: did the site answer, the only thing uptime
counts) and separate hourly expiry endpoints (cert-<id>, domain-<id>), so an expiring certificate
never reads as an outage. Gatus fails those too when the site is down or a lookup fails, so their
alerts only wake worker.jobs.tls.run_expiry_check, which looks for itself; they never open an issue
on their own.

Gatus reloads the file when it changes. Apps the SSRF guard refuses are left out, with all their
endpoints, and so are repo-only apps (no website) and apps app.services.app_gate keeps closed
(pending, paused); apps whose name doesn't resolve stay in, so Gatus reports them as down.
JSON is valid YAML, so no YAML library is needed.
Uses: app.models (App, Job, Server, ServerAudit), app.services (app_gate, settings,
suspension), core.targets, core.config, core.uptime (intervals), worker.queue.
Used by: worker.housekeeping, worker.scheduling, worker.jobs.tls, app.routes.uptime, tests.
"""

import hashlib
import json
import logging
import os
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, Job, Server, ServerAudit
from app.services import alert_topics, app_gate, suspension
from app.services.settings import get_setting
from core.bounded_read import read_capped
from core.config import get_settings
from core.host_block import HostBlock, detect_block
from core.targets import (
    TargetBlocked,
    TargetUnresolvable,
    check_url_resolved,
    guarded_client,
    resolve_checked,
)
from core.uptime import EXPIRY_INTERVAL, check_interval, has_domain
from worker.jobs.app_header import header_for
from worker.queue import enqueue

BODY_BYTES = 8192  # as much of a body as core.host_block reads

log = logging.getLogger("secflash.uptime")

GROUP = "apps"
SERVER_GROUP = "servers"
EXPIRY_GROUP = "expiry"
EXPIRY_KIND = "expiry_check"
CERT_PREFIX = "cert-"
DOMAIN_PREFIX = "domain-"
# Don't change these fields lightly: Gatus forgets a triggered alert whose checksum (these fields)
# changed, and then an open "App is down" issue never gets its "resolved".
DOWN_ALERT: dict[str, Any] = {
    "type": "custom",
    "failure-threshold": 3,
    "success-threshold": 2,
    "send-on-resolved": True,
}
# Two hourly failures, so a short outage wakes nothing. The daily reminder keeps a failing endpoint
# looked at: Gatus alerts once, and days left, severity or the real cause can change after that.
EXPIRY_ALERT: dict[str, Any] = {
    "type": "custom",
    "failure-threshold": 2,
    "success-threshold": 1,
    "send-on-resolved": True,
    "minimum-reminder-interval": "24h",
}


def endpoint_name(app_id: int) -> str:
    return f"app-{app_id}"


def endpoint_key(app_id: int) -> str:
    # Gatus keys are "<group>_<name>" with spaces, slashes, dots, commas and # replaced.
    return f"{GROUP}_{endpoint_name(app_id)}"


def expiry_app_id(endpoint: str) -> int | None:
    """The app behind a certificate or domain endpoint name, None for any other name."""
    for prefix in (CERT_PREFIX, DOMAIN_PREFIX):
        if endpoint.startswith(prefix):
            suffix = endpoint.removeprefix(prefix)
            return int(suffix) if suffix.isdecimal() else None
    return None


def queue_expiry_check(db: Session, app_id: int) -> None:
    """Ask the worker to look at this app's certificate and domain. One waiting look is enough."""
    waiting = db.scalar(
        select(Job.id)
        .where(
            Job.kind == EXPIRY_KIND,
            Job.status == "queued",
            Job.payload["app_id"].as_integer() == app_id,
        )
        .limit(1)
    )
    if waiting is None:
        enqueue(db, EXPIRY_KIND, {"app_id": app_id})


def server_endpoint_name(server_id: int) -> str:
    return f"server-{server_id}"


def endpoint_key_for_server(server_id: int) -> str:
    return f"{SERVER_GROUP}_{server_endpoint_name(server_id)}"


def watch_port(ssh_port: int, open_ports: Sequence[int] | None) -> int:
    """The port that shows the box is up: SSH unless the last audit found it closed (a server
    reached only over WireGuard would read as down for ever), then the web ports."""
    if not open_ports or ssh_port in open_ports:
        return ssh_port
    return next((p for p in (443, 80) if p in open_ports), open_ports[0])


def _server_endpoints(
    servers: Iterable[Server], ports: dict[int, int], alert: dict[str, Any], check_dns: bool
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for server in servers:
        port = ports.get(server.id, server.ssh_port)
        if check_dns:
            try:
                resolve_checked(server.host, port)
            except TargetUnresolvable as exc:
                log.warning("server %s doesn't resolve, Gatus will report it: %s", server.id, exc)
            except TargetBlocked as exc:
                log.warning("server %s left out of Gatus: %s", server.id, exc)
                continue
        host = f"[{server.host}]" if ":" in server.host else server.host
        out.append(
            {
                "name": server_endpoint_name(server.id),
                "group": SERVER_GROUP,
                "url": f"tcp://{host}:{port}",
                "interval": check_interval(server.uptime_minutes),
                "client": {"timeout": "10s"},
                "conditions": ["[CONNECTED] == true"],
                "alerts": [alert],
            }
        )
    return out


def _expiry_endpoints(
    app: App, url: str, client: dict[str, Any], cert_days: int, domain_days: int
) -> list[dict[str, Any]]:
    """What can expire on this app: a certificate on https, a registration on a domain name."""
    checks: list[tuple[str, str]] = []
    if url.startswith("https://"):
        checks.append((f"{CERT_PREFIX}{app.id}", f"[CERTIFICATE_EXPIRATION] > {cert_days * 24}h"))
    if app.host and has_domain(app.host):
        checks.append((f"{DOMAIN_PREFIX}{app.id}", f"[DOMAIN_EXPIRATION] > {domain_days * 24}h"))
    return [
        {
            "name": name,
            "group": EXPIRY_GROUP,
            "url": url,
            "interval": EXPIRY_INTERVAL,
            "client": client,
            "conditions": [condition],
            "alerts": [EXPIRY_ALERT],
        }
        for name, condition in checks
    ]


def firewall_answer(app: App) -> HostBlock | None:
    """One GET of the app's home page (through the SSRF guard, redirects not followed): the
    firewall block it got, or None when it answered normally or not at all. Run only after Gatus
    says the app is down, to tell a challenge page (a 403 with a firewall's headers) from an
    outage."""
    if not app.url:
        return None
    try:
        with (
            guarded_client(
                app.allowed_ports, timeout=8, follow_redirects=False, scoped_header=header_for(app)
            ) as client,
            client.stream("GET", app.url + "/") as r,
        ):
            body = read_capped(r, BODY_BYTES)
            return detect_block(r.status_code, r.headers, body)
    except (httpx.HTTPError, TargetBlocked):
        return None


def build_config(
    apps: list[App],
    *,
    servers: Iterable[Server] = (),
    watch_ports: dict[int, int] | None = None,
    check_dns: bool = True,
    heartbeat_url: str = "",
    cert_days: int = 14,
    domain_days: int = 30,
) -> dict[str, Any]:
    s = get_settings()
    heartbeat = heartbeat_url or s.heartbeat_url  # Integrations, else .env
    endpoints: list[dict[str, Any]] = []
    # Don't follow redirects: a 3xx is "up" (< 400), and following one would let the monitored app
    # bounce Gatus to an internal address the SSRF guard never saw.
    client = {"timeout": "10s", "ignore-redirect": True}
    for app in apps:
        if not app.url or not app.host:
            continue  # a repo-only app has no website to watch
        url = app.url + "/"
        if check_dns:
            try:
                check_url_resolved(url, app.allowed_ports)
            except TargetUnresolvable as exc:
                log.warning("app %s doesn't resolve, Gatus will report it down: %s", app.id, exc)
            except TargetBlocked as exc:
                log.warning("app %s left out of Gatus: %s", app.id, exc)
                continue
        endpoints.append(
            {
                "name": endpoint_name(app.id),
                "group": GROUP,
                "url": url,
                "interval": check_interval(app.uptime_minutes),
                "client": client,
                # [CONNECTED] first: when no answer comes Gatus leaves the status at 0, and 0 < 400.
                # A slow answer is still an answer; the time is recorded on every check anyway.
                "conditions": ["[CONNECTED] == true", "[STATUS] < 400"],
                "alerts": [DOWN_ALERT],
            }
        )
        endpoints += _expiry_endpoints(app, url, client, cert_days, domain_days)
    endpoints += _server_endpoints(servers, watch_ports or {}, DOWN_ALERT, check_dns)
    # Gatus watching the app itself keeps the config valid with no apps yet.
    endpoints.append(
        {
            "name": "secflash-api",
            "group": "self",
            "url": f"{s.api_internal_url}/api/health",
            "interval": "1m",
            "conditions": ["[STATUS] == 200"],
        }
    )
    if heartbeat:
        # Outside heartbeat: if these pings stop, the outside service alerts you.
        endpoints.append(
            {
                "name": "heartbeat",
                "group": "self",
                "url": heartbeat,
                "interval": "5m",
                "conditions": ["[STATUS] == 200"],
            }
        )
    config: dict[str, Any] = {
        "storage": {"type": "sqlite", "path": "/data/gatus.db"},
        "web": {"port": 8080},
        "endpoints": endpoints,
    }
    if s.gatus_webhook_token:
        config["alerting"] = {
            "custom": {
                "url": f"{s.api_internal_url}/api/hooks/gatus",
                "method": "POST",
                "headers": {
                    "Authorization": f"Bearer {s.gatus_webhook_token}",
                    "Content-Type": "application/json",
                    "X-SecFlash": "1",
                },
                "body": json.dumps(
                    {
                        "endpoint": "[ENDPOINT_NAME]",
                        "group": "[ENDPOINT_GROUP]",
                        "state": "[ALERT_TRIGGERED_OR_RESOLVED]",
                        "errors": "[RESULT_ERRORS]",
                        "conditions": "[RESULT_CONDITIONS]",
                    }
                ),
                "placeholders": {
                    "ALERT_TRIGGERED_OR_RESOLVED": {
                        "TRIGGERED": "triggered",
                        "RESOLVED": "resolved",
                    }
                },
            }
        }
    return config


def sync_gatus_config(db: Session, path: str | None = None) -> bool:
    """Write the config if it changed. Returns True when the file was written."""
    target = Path(path or get_settings().gatus_config_path)
    if not target.parent.exists():
        return False
    # A suspended install watches nothing: no apps (app_gate), no servers, no heartbeat.
    quiet = suspension.is_suspended(db)
    apps = app_gate.watched_apps(db)
    others = select(Server).where(Server.is_local.is_(False)).order_by(Server.id)
    servers = [] if quiet else list(db.scalars(others))
    config = build_config(
        apps,
        servers=servers,
        watch_ports={s.id: _watched(db, s) for s in servers},
        heartbeat_url="" if quiet else get_setting(db, "heartbeat_url"),
        cert_days=alert_topics.number(db, alert_topics.CERT_DAYS),
        domain_days=alert_topics.number(db, alert_topics.DOMAIN_DAYS),
    )
    text = json.dumps(config, indent=2, sort_keys=True)
    if target.exists() and _digest(target.read_text(encoding="utf-8")) == _digest(text):
        return False
    tmp = target.with_suffix(".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.chmod(tmp, 0o640)
    tmp.replace(target)
    log.info("wrote Gatus config with %d apps", len(apps))
    return True


def _watched(db: Session, server: Server) -> int:
    data = db.scalar(
        select(ServerAudit.data)
        .where(ServerAudit.server_id == server.id, ServerAudit.status == "done")
        .order_by(ServerAudit.id.desc())
        .limit(1)
    )
    return watch_port(server.ssh_port, (data or {}).get("open_ports"))


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()
