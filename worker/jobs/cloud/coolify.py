"""Coolify: a self-hosted instance (or Coolify Cloud) at the address the person saved, read with an
API token that has only the read permission, so Coolify redacts every password and variable value
(https://coolify.io/docs/api-reference/permissions). Reads the instance version, the applications,
databases and servers, and flags a database published on a public port, an app served only over
plain HTTP or without forced HTTPS, an app whose variables go into the build as build arguments,
a database with no scheduled backup, and an instance behind Coolify's newest release. Only GET is
sent; environment variables are never asked for. Applications and servers are listed for Find
your apps.

API (all GET, Bearer token, https://coolify.io/docs/api-reference/authorization):
/api/v1/version (plain text), /api/v1/applications
(https://coolify.io/docs/api-reference/api/operations/list-applications), /api/v1/databases
with backup_configs (https://coolify.io/docs/api-reference/api/operations/list-databases),
/api/v1/servers (https://coolify.io/docs/api-reference/api/operations/list-servers).

Uses: core.coolify_site, worker.jobs.cloud (base, coolify_http, found, watch).
Used by: worker.jobs.cloud.
"""

import ipaddress
import re
from functools import partial
from typing import Any

from core.coolify_site import CoolifyUrlInvalid, clean_coolify_url
from core.findings import FindingIn, Severity
from worker.jobs.cloud import coolify_http as http
from worker.jobs.cloud import found
from worker.jobs.cloud.base import CloudError, Skipped, finding
from worker.jobs.cloud.watch import Watch, switch

MAX_ITEMS = 500
# Build packs where Coolify builds the image itself and passes variables in at build time.
BUILT_HERE = ("nixpacks", "dockerfile", "railpack")
# Database kinds Coolify can back up on a schedule (Postgres, MySQL, MariaDB, MongoDB).
BACKED_UP = ("postgresql", "mysql", "mariadb", "mongodb")
_VERSION = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([a-z]+)\.?([\d.]*))?$")


def version_key(text: str) -> tuple[int, ...] | None:
    """A Coolify version as a sortable tuple: 4.0.0-beta.420.6 sorts below 4.0.0. None when the
    text isn't a version we can compare."""
    m = _VERSION.match(text.strip())
    if not m:
        return None
    main = tuple(int(n) for n in m.group(1, 2, 3))
    if not m.group(4):
        return (*main, 1)
    extra = tuple(int(n) for n in m.group(5).split(".") if n)
    return (*main, 0, *extra)


def _urls(app: dict[str, Any]) -> list[str]:
    return [u.strip() for u in str(app.get("fqdn") or "").split(",") if u.strip()]


def _settings(app: dict[str, Any]) -> dict[str, Any]:
    s = app.get("settings")
    return s if isinstance(s, dict) else {}


def _app_findings(app: dict[str, Any]) -> list[FindingIn]:
    uuid, name = app.get("uuid"), str(app.get("name"))
    settings = _settings(app)
    urls = _urls(app)
    out: list[FindingIn] = []
    secure = [u for u in urls if u.lower().startswith("https://")]
    if urls and not secure:
        out.append(
            finding(
                f"cloud.coolify.no_https.{uuid}",
                Severity.info,
                f"{name} is served over plain HTTP only",
                f"coolify:{name}",
                "Every domain of this app starts with http://, so Coolify serves it without a "
                "certificate.",
                "In Coolify, open the app, General, Domains, and write each one with https://.",
                {"domains": urls[:5]},
            )
        )
    if secure and settings.get("is_force_https_enabled") is False:
        out.append(
            finding(
                f"cloud.coolify.no_force_https.{uuid}",
                Severity.info,
                f"{name} doesn't force HTTPS",
                f"coolify:{name}",
                "Visitors arriving over plain HTTP stay on it.",
                "In Coolify, open the app, Advanced, and turn on Force HTTPS.",
                {"domain": secure[0]},
            )
        )
    built_here = str(app.get("build_pack") or "") in BUILT_HERE
    if built_here and settings.get("use_build_secrets") is False:
        out.append(
            finding(
                f"cloud.coolify.build_args.{uuid}",
                Severity.info,
                f"{name} passes its variables to the build as build arguments",
                f"coolify:{name}",
                "Build secrets are off, so variables available during the build go in as build "
                "arguments, which can stay in the image's metadata.",
                "In Coolify, open the app and set Build secrets to Docker BuildKit secrets, or "
                "make secret variables runtime only.",
                {"build_pack": app.get("build_pack")},
            )
        )
    return out


def _backed_up(db: dict[str, Any]) -> bool | None:
    """Whether a scheduled backup is on; None when Coolify can't back up this kind or didn't say."""
    kind = str(db.get("database_type") or "")
    configs = db.get("backup_configs")
    if not any(k in kind for k in BACKED_UP) or not isinstance(configs, list):
        return None
    return any(isinstance(c, dict) and c.get("enabled") is True for c in configs)


def _db_findings(db: dict[str, Any]) -> list[FindingIn]:
    uuid, name = db.get("uuid"), str(db.get("name"))
    out: list[FindingIn] = []
    if db.get("is_public") is True:
        out.append(
            finding(
                f"cloud.coolify.public_database.{uuid}",
                Severity.medium,
                f"Database {name} is reachable from the internet",
                f"coolify:{name}",
                "It is published on a public port, so the password is all that stands between "
                "it and anyone on the internet.",
                "In Coolify, open the database and turn off Make it publicly available. Apps on "
                "the same server use the internal address.",
                {"port": db.get("public_port"), "type": db.get("database_type")},
            )
        )
    if _backed_up(db) is False:
        out.append(
            finding(
                f"cloud.coolify.no_backup.{uuid}",
                Severity.medium,
                f"Database {name} has no scheduled backup",
                f"coolify:{name}",
                "No backup schedule is on, so a broken disk or a bad query loses the data.",
                "In Coolify, open the database, Backups, and add a schedule, ideally to S3 "
                "storage off the server.",
                {"type": db.get("database_type")},
            )
        )
    return out


def _version_finding(current: str, newest: str) -> list[FindingIn]:
    have, latest = version_key(current), version_key(newest)
    if have is None or latest is None or have >= latest:
        return []
    return [
        finding(
            "cloud.coolify.outdated",
            Severity.info,
            "Coolify is behind its newest release",
            "coolify:instance",
            f"This instance runs {current}; the newest release is {newest}. Coolify fixes "
            "security holes in new releases.",
            "In Coolify, open Settings, Updates, and upgrade, or turn on auto-update.",
            {"version": current, "latest": newest},
        )
    ]


def _public_ip(value: Any) -> bool:
    try:
        return ipaddress.ip_address(str(value)).is_global
    except ValueError:
        return False


def _version(c: Any, url: str) -> str:
    """The instance's version: plain text, or a JSON string when the answer is JSON."""
    return http.get(c, url).text.strip().strip('"')[:40]


def _list(c: Any, url: str) -> list[dict[str, Any]]:
    items = http.get_json(c, url)
    if not isinstance(items, list):
        raise CloudError("Coolify's answer couldn't be read. Is the address a Coolify?")
    return [i for i in items if isinstance(i, dict)][:MAX_ITEMS]


def _watch(watch: Watch, apps: list[dict[str, Any]], dbs: list[dict[str, Any]]) -> None:
    for db in dbs:
        if isinstance(db.get("is_public"), bool):
            title = f"{db.get('name')}: public port"
            watch.note(f"db.{db.get('uuid')}.public", title, switch(db["is_public"]), notable=True)
    for app in apps:
        force = _settings(app).get("is_force_https_enabled")
        if isinstance(force, bool):
            title = f"{app.get('name')}: Force HTTPS"
            watch.note(f"app.{app.get('uuid')}.force_https", title, switch(force), notable=True)


def check(token: str, url: str = "") -> tuple[list[FindingIn], dict[str, Any]]:
    try:
        base = clean_coolify_url(url)
    except CoolifyUrlInvalid as exc:
        raise CloudError(str(exc)) from exc
    skipped, watch = Skipped(), Watch()
    findings: list[FindingIn] = []
    with http.client(base, token) as c:
        api = f"{base}/api/v1"
        apps = _list(c, f"{api}/applications")
        dbs = skipped.read_item(
            "Databases",
            "read",
            ("cloud.coolify.public_database.", "cloud.coolify.no_backup."),
            partial(_list, c, f"{api}/databases"),
        )
        servers = skipped.read_item("Servers", "read", (), partial(_list, c, f"{api}/servers"))
        current = skipped.try_read(
            "Version", "", ("cloud.coolify.outdated",), partial(_version, c, f"{api}/version")
        )
    newest = (
        skipped.try_read("Newest version", "", ("cloud.coolify.outdated",), http.latest_version)
        if current
        else None
    )
    for app in apps:
        findings += _app_findings(app)
    for db in dbs or []:
        findings += _db_findings(db)
    if current and newest:
        findings += _version_finding(current, newest)
    if current:
        watch.note("version", "Coolify version", current)
    _watch(watch, apps, dbs or [])
    entries = [found.app(a.get("name"), u) for a in apps for u in _urls(a)]
    entries += [
        found.server(s.get("name"), s.get("ip")) for s in servers or [] if _public_ip(s.get("ip"))
    ]
    data = {
        "version": current or "",
        "latest": newest or "",
        "apps": [{"name": str(a.get("name")), "domains": _urls(a)[:5]} for a in apps],
        "databases": [
            {
                "name": str(d.get("name")),
                "type": str(d.get("database_type") or ""),
                "public": d.get("is_public") is True,
                "backed_up": _backed_up(d),
            }
            for d in dbs or []
        ],
        "skipped": skipped.as_data(),
        "watch": watch.as_data(),
        "found": found.listed(entries),
    }
    return findings, data
