"""Country and network of an IP address, offline, for the data flow map (where third parties'
servers are, and which network owns each address: a hosting company or a home ISP).

Uses DB-IP's free "IP to Country Lite" and "IP to ASN Lite" databases (CC BY 4.0: "IP Geolocation
by DB-IP", https://db-ip.com), downloaded monthly into the data folder. A server's country is not
the company's legal home (a US company with an EU server is still a US company); the page says so.
Uses: httpx, maxminddb, core.config. Used by: worker.jobs.page_visit, worker.jobs.page_findings,
worker.housekeeping.
"""

import gzip
import logging
import os
import shutil
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import maxminddb

from core.config import get_settings

log = logging.getLogger("secflash.worker")

URL = "https://download.db-ip.com/free/dbip-country-lite-{month}.mmdb.gz"
ASN_URL = "https://download.db-ip.com/free/dbip-asn-lite-{month}.mmdb.gz"
REFRESH_EVERY = 30 * 24 * 3600
RETRY_AFTER = 24 * 3600
# EU member states plus the other EEA countries (same data protection rules).
EU_EEA = {
    *("AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE"),
    *("IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE"),
    *("IS", "LI", "NO"),  # EEA, outside the EU
}

_readers: dict[str, tuple[Any, float]] = {}  # database file: (reader, the file's mtime)


def db_path() -> Path:
    return Path(get_settings().data_dir) / "geo" / "dbip-country-lite.mmdb"


def asn_path() -> Path:
    return Path(get_settings().data_dir) / "geo" / "dbip-asn-lite.mmdb"


def refresh_geo_db(*, now: float | None = None, client: httpx.Client | None = None) -> bool:
    """Download this month's databases (or last month's) when ours are missing or a month old:
    the country one, then the network one. True when either was updated."""
    country_new = _refresh(db_path(), URL, "country", now, client)
    return _refresh(asn_path(), ASN_URL, "network", now, client) or country_new


def _refresh(
    path: Path, url: str, label: str, now: float | None, client: httpx.Client | None
) -> bool:
    now = time.time() if now is None else now
    if path.exists() and now - path.stat().st_mtime < REFRESH_EVERY:
        return False
    # A failed try waits a day: housekeeping runs every 30 s, and each try can hold the queue
    # for up to two minutes when outbound access is down.
    tried = path.with_suffix(".tried")
    if tried.exists() and now - tried.stat().st_mtime < RETRY_AFTER:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    tried.touch()
    os.utime(tried, (now, now))
    today = datetime.fromtimestamp(now, UTC)
    months = [today.strftime("%Y-%m"), (today.replace(day=1) - timedelta(days=1)).strftime("%Y-%m")]
    c = client or httpx.Client(timeout=120, follow_redirects=True)
    try:
        for month in months:
            r = c.get(url.format(month=month))
            if r.status_code != 200:
                continue
            tmp = path.with_suffix(".tmp")
            tmp.write_bytes(gzip.decompress(r.content))
            maxminddb.open_database(str(tmp)).close()  # refuse a broken file
            shutil.move(str(tmp), path)
            tried.unlink(missing_ok=True)
            log.info("%s database updated (%s)", label, month)
            return True
    except (httpx.HTTPError, OSError, ValueError) as exc:
        log.warning("%s database update failed: %s", label, exc)
    finally:
        if client is None:
            c.close()
    return False


def _record(path: Path, ip: str) -> dict[str, Any] | None:
    """The database's record for an address; None when unknown or the file is missing."""
    if not path.exists():
        return None
    mtime = path.stat().st_mtime
    reader, seen = _readers.get(str(path), (None, 0.0))
    if reader is None or mtime != seen:
        try:
            reader = maxminddb.open_database(str(path))
        except (OSError, ValueError):
            return None
        _readers[str(path)] = (reader, mtime)
    try:
        rec = reader.get(ip)
    except ValueError:
        return None
    return rec if isinstance(rec, dict) else None


def country(ip: str) -> str | None:
    """ISO country code of an IP address, or None when unknown or the database is missing."""
    rec = _record(db_path(), ip)
    code = ((rec or {}).get("country") or {}).get("iso_code")
    return str(code) if code else None


def network(ip: str) -> str | None:
    """The name of the network that owns an IP address (its AS organisation, "Hetzner Online
    GmbH", "Deutsche Telekom AG"), or None when unknown or the database is missing."""
    rec = _record(asn_path(), ip)
    name = str((rec or {}).get("autonomous_system_organization") or "").strip()
    return name[:120] or None
