"""CISA's Vulnrichment notes (CC0) for the CVEs in your packages: whether CISA saw public exploit
code or attacks, whether an attack can run automatically, and whether the attacker gets full
control. Only CVEs that matched a package you use are asked for, one small file each, and three
fields per CVE are kept in the data folder. A missing note never stops a scan.
Uses: httpx, core.config. Used by: worker.jobs.security.exploit_data, worker.jobs.code_scan,
worker.jobs.threats.run.
"""

import json
import logging
import os
import re
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import httpx

from core.config import get_settings

log = logging.getLogger("secflash.worker")

URL = "https://raw.githubusercontent.com/cisagov/vulnrichment/develop/{year}/{bucket}/{cve}.json"
CVE_RE = re.compile(r"^CVE-(\d{4})-(\d{4,})$")
ASK_AGAIN = 7 * 24 * 3600  # a note (or "no note") older than this is asked for again
FORGET = 90 * 24 * 3600  # a CVE nobody asked about for this long leaves the file
MAX_ASK = 200  # files asked for in one refresh
MAX_BYTES = 2_000_000  # one CVE record; the big ones are about 60 KB
# The values CISA's SSVC decision points take; anything else is not kept.
EXPLOITATION = ("none", "poc", "active")
AUTOMATABLE = ("yes", "no")
IMPACT = ("partial", "total")


def cache_path() -> Path:
    return Path(get_settings().data_dir) / "exploit-data" / "vulnrichment.json"


def url_for(cve: str) -> str | None:
    """Where the repo keeps one CVE: <year>/<number // 1000>xxx/<cve>.json."""
    m = CVE_RE.match(cve)
    if m is None:
        return None
    return URL.format(year=m.group(1), bucket=f"{int(m.group(2)) // 1000}xxx", cve=cve)


def parse(raw: bytes) -> dict[str, str]:
    """The three SSVC answers from CISA's own container of a CVE record ("e" exploitation, "a"
    automatable, "t" technical impact); empty when CISA added none. Raises ValueError for
    anything that isn't a CVE record."""
    doc = json.loads(raw)
    if not isinstance(doc, dict) or "cveMetadata" not in doc:
        raise ValueError("not a CVE record")
    out: dict[str, str] = {}
    for adp in (doc.get("containers") or {}).get("adp") or []:
        if (adp.get("providerMetadata") or {}).get("shortName") != "CISA-ADP":
            continue
        for metric in adp.get("metrics") or []:
            other = metric.get("other") or {}
            if other.get("type") != "ssvc":
                continue
            for option in (other.get("content") or {}).get("options") or []:
                for key, value in option.items():
                    value = str(value).lower()
                    if key == "Exploitation" and value in EXPLOITATION:
                        out["e"] = value
                    elif key == "Automatable" and value in AUTOMATABLE:
                        out["a"] = value
                    elif key == "Technical Impact" and value in IMPACT:
                        out["t"] = value
    return out


def read_cache() -> dict[str, dict[str, Any]]:
    try:
        data = json.loads(cache_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _write(cache: dict[str, dict[str, Any]]) -> None:
    path = cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(cache, separators=(",", ":"), sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)


def refresh(
    cves: Iterable[str],
    *,
    client: httpx.Client | None = None,
    now: float | None = None,
    limit: int = MAX_ASK,
    budget: float = 60.0,
) -> int:
    """Ask for the notes of these CVEs that are missing or a week old, at most `limit` files and
    `budget` seconds. A CVE CISA has no file for is kept as "no note", so it isn't asked again
    for a week. A failed request changes nothing. Returns how many files were asked for."""
    now = time.time() if now is None else now
    cache = read_cache()
    due = sorted(
        c
        for c in set(cves)
        if url_for(c) and now - float((cache.get(c) or {}).get("at") or 0) >= ASK_AGAIN
    )[:limit]
    if not due:
        return 0
    deadline = time.monotonic() + budget
    c = client or httpx.Client(
        timeout=15, follow_redirects=True, headers={"User-Agent": "SecFlash (self-hosted)"}
    )
    asked = 0
    try:
        for cve in due:
            if time.monotonic() >= deadline:
                break
            url = url_for(cve) or ""
            asked += 1
            try:
                r = c.get(url)
                if r.status_code == 404:
                    cache[cve] = {"at": now}
                elif r.status_code == 200 and len(r.content) <= MAX_BYTES:
                    cache[cve] = {**parse(r.content), "at": now}
            except (httpx.HTTPError, ValueError) as exc:
                log.warning("Vulnrichment note for %s failed: %s", cve, type(exc).__name__)
    finally:
        if client is None:
            c.close()
    for cve in [k for k, v in cache.items() if now - float(v.get("at") or 0) > FORGET]:
        del cache[cve]
    try:
        _write(cache)
    except OSError as exc:
        log.warning("Vulnrichment notes not saved: %s", exc)
    return asked


def notes(cves: Iterable[str]) -> dict[str, dict[str, str]]:
    """The kept notes of these CVEs, only those CISA wrote something for."""
    cache = read_cache()
    out = {}
    for cve in set(cves):
        entry = cache.get(cve) or {}
        note: dict[str, str] = {k: str(entry[k]) for k in ("e", "a", "t") if k in entry}
        if note:
            out[cve] = note
    return out


SCAN_LIMIT = 60  # files a scan may ask for itself; the threat sync asks for the rest
SCAN_BUDGET = 20.0


def fill_for_scan(cves: Iterable[str]) -> None:
    """Before a scan rates its package holes: the notes it is missing, within a small budget.
    Never raises; without an answer the scan rates as before."""
    try:
        refresh(cves, limit=SCAN_LIMIT, budget=SCAN_BUDGET)
    except Exception as exc:  # noqa: BLE001 (outside data must never fail a scan)
        log.warning("Vulnrichment notes not read: %s", type(exc).__name__)
