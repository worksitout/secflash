"""Reads OSV without downloading it whole: each ecosystem's modified_id.csv as a stream, newest
first, down to the last time seen (an unchanged list costs one conditional request), then changed
records by id. That sends nothing about your stack. Only `query` does: one package and version,
after a local name match. Uses: httpx, worker.jobs.threats.severity.
Used by: worker.jobs.threats (match, run).
"""

import re
from collections import deque
from collections.abc import Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from itertools import batched
from typing import Any

import httpx

from worker.jobs.threats import severity

BUCKET = "https://osv-vulnerabilities.storage.googleapis.com"
# The batch endpoint answers with ids only. The plain /v1/query sends every matching record whole:
# megabytes for one distro package, which took the light worker past its memory cap.
QUERY_URL = "https://api.osv.dev/v1/querybatch"
# One run takes this many changes per ecosystem; a burst carries over to the next run.
MAX_CHANGES = 1500
# Ubuntu and Debian records run to hundreds of KB each. Parsing several at once in threads made the
# light worker's memory climb past its cap (measured on the live box, 2026-11-10: each thread's
# allocator keeps what it freed). Two at a time, a dozen ahead of the reader, stays flat.
FETCH_THREADS = 2
FETCH_CHUNK = 12
MAX_RECORD_BYTES = 5_000_000
MAX_QUERY_PAGES = 5
MAX_TITLE = 300
_SAFE_ID = re.compile(r"^[A-Za-z0-9._:-]{1,120}$")
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")
_STAMP = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?Z?$")


class OsvError(RuntimeError):
    """OSV didn't answer as it should. The message is safe to show on the page."""


def stamp(raw: str) -> str:
    """A time as text that sorts correctly: OSV's fractions vary from 0 to 9 digits."""
    m = _STAMP.match(raw.strip())
    if m is None:
        return raw.strip()
    return f"{m[1]}.{(m[2] or '').ljust(9, '0')[:9]}"


@dataclass
class Changes:
    ids: list[tuple[str, str]] = field(default_factory=list)  # (time, id), oldest first
    cursor: str = ""  # the newest time in ids
    etag: str = ""  # only when the whole list was taken
    behind: bool = False  # more changes wait
    unchanged: bool = False


def read_changes(
    client: httpx.Client, bucket: str, *, since: str, etag: str = "", cap: int = MAX_CHANGES
) -> Changes:
    """The changes after `since`, oldest first and at most `cap`, so the cursor only ever moves
    past what was really handled."""
    url = f"{BUCKET}/{bucket}/modified_id.csv"
    headers = {"If-None-Match": etag} if etag else {}
    kept: deque[tuple[str, str]] = deque(maxlen=cap)
    dropped = ""
    try:
        with client.stream("GET", url, headers=headers) as r:
            if r.status_code == 304:
                return Changes(unchanged=True)
            if r.status_code != 200:
                raise OsvError(f"The change list answered HTTP {r.status_code}.")
            new_etag = r.headers.get("etag", "")
            for line in r.iter_lines():
                at, _, osv_id = line.partition(",")
                if not osv_id:
                    continue
                when = stamp(at)
                if when <= since:
                    break
                if len(kept) == cap:
                    dropped = kept[0][0]
                kept.append((when, osv_id.strip()))
    except httpx.HTTPError as exc:
        raise OsvError(f"The change list couldn't be read: {type(exc).__name__}.") from exc
    if not kept:
        return Changes(etag=new_etag)
    ids = list(reversed(kept))
    behind = bool(dropped)
    if behind and dropped == ids[-1][0]:
        # The cut fell inside one timestamp: leave that timestamp whole for the next run.
        trimmed = [row for row in ids if row[0] != dropped]
        ids = trimmed or ids
    return Changes(ids=ids, cursor=ids[-1][0], etag="" if behind else new_etag, behind=behind)


def _fetch(client: httpx.Client, bucket: str, osv_id: str) -> dict[str, Any] | None:
    if not _SAFE_ID.match(osv_id):
        return None
    try:
        r = client.get(f"{BUCKET}/{bucket}/{osv_id}.json")
    except httpx.HTTPError as exc:
        raise OsvError(f"A record couldn't be read: {type(exc).__name__}.") from exc
    if r.status_code == 404:  # replaced or removed since the list was made
        return None
    if r.status_code != 200:
        raise OsvError(f"A record answered HTTP {r.status_code}.")
    if len(r.content) > MAX_RECORD_BYTES:
        return None
    try:
        doc = r.json()
    except ValueError as exc:
        raise OsvError("A record wasn't JSON.") from exc
    return _slim(doc) if isinstance(doc, dict) else None


_SEVERITY_KEYS = ("severity", "urgency")


def _slim(doc: dict[str, Any]) -> dict[str, Any]:
    """The record without what nothing here reads. A distro's kernel record lists thousands of
    versions and runs to megabytes; sixty of those held whole took the light worker past its
    memory cap. parse_record and severity.of_record give the same answer for the slim record."""
    for key in ("references", "credits", "schema_version"):
        doc.pop(key, None)
    details = str(doc.get("details") or "").strip().splitlines()
    doc["details"] = details[0][:MAX_TITLE] if details else ""
    _keep_severity(doc, "database_specific")
    for entry in doc.get("affected") or []:
        if not isinstance(entry, dict):
            continue
        entry.pop("versions", None)
        for part in ("database_specific", "ecosystem_specific"):
            _keep_severity(entry, part)
    return doc


def _keep_severity(holder: dict[str, Any], key: str) -> None:
    part = holder.get(key)
    if isinstance(part, dict):
        holder[key] = {k: part[k] for k in _SEVERITY_KEYS if k in part}


def fetch_records(
    client: httpx.Client, bucket: str, ids: Sequence[str]
) -> Iterator[tuple[str, dict[str, Any] | None]]:
    """(id, record or None when it's gone), in order. Raises OsvError at the first that fails, so
    the caller keeps its cursor on the last record it handled."""
    with ThreadPoolExecutor(FETCH_THREADS, thread_name_prefix="osv") as pool:
        for chunk in batched(ids, FETCH_CHUNK):
            yield from zip(chunk, pool.map(lambda i: _fetch(client, bucket, i), chunk), strict=True)


def _query_version(ecosystem: str, version: str) -> str:
    return version.removeprefix("v") if ecosystem == "Go" else version


def query(client: httpx.Client, ecosystem: str, name: str, version: str) -> set[str]:
    """The advisory ids OSV lists for this one package version."""
    asked: dict[str, Any] = {
        "package": {"name": name, "ecosystem": ecosystem},
        "version": _query_version(ecosystem, version),
    }
    out: set[str] = set()
    for _ in range(MAX_QUERY_PAGES):
        try:
            r = client.post(QUERY_URL, json={"queries": [asked]})
        except httpx.HTTPError as exc:
            raise OsvError(f"The query couldn't reach OSV: {type(exc).__name__}.") from exc
        if r.status_code != 200:
            raise OsvError(f"The query answered HTTP {r.status_code}.")
        try:
            answer = (r.json().get("results") or [{}])[0]
            out.update(str(vuln.get("id")) for vuln in answer.get("vulns") or [])
            token = answer.get("next_page_token")
        except (AttributeError, IndexError, TypeError, ValueError) as exc:
            raise OsvError("The query's answer couldn't be read.") from exc
        if not token:
            break
        asked["page_token"] = token
    return out


@dataclass
class Affected:
    ecosystem: str
    name: str
    fixed: list[str] = field(default_factory=list)


@dataclass
class Advisory:
    id: str
    aliases: list[str]
    cves: list[str]
    kind: str  # package or malicious
    title: str
    severity: str
    packages: list[Affected]
    published: str = ""
    modified: str = ""
    withdrawn: bool = False


def _title(doc: dict[str, Any], osv_id: str) -> str:
    text = str(doc.get("summary") or "").strip()
    if not text:
        lines = str(doc.get("details") or "").strip().splitlines()
        text = lines[0] if lines else osv_id
    return text[:MAX_TITLE]


def _packages(doc: dict[str, Any]) -> list[Affected]:
    out: dict[tuple[str, str], Affected] = {}
    for entry in doc.get("affected") or []:
        pkg = entry.get("package") or {}
        ecosystem, name = str(pkg.get("ecosystem") or ""), str(pkg.get("name") or "")
        if not ecosystem or not name:
            continue
        row = out.setdefault((ecosystem, name), Affected(ecosystem, name))
        for rng in entry.get("ranges") or []:
            for event in rng.get("events") or []:
                fixed = event.get("fixed")
                if fixed and str(fixed) not in row.fixed:
                    row.fixed.append(str(fixed))
    return list(out.values())


def parse_record(doc: dict[str, Any]) -> Advisory:
    osv_id = str(doc.get("id") or "")
    aliases = [str(a) for a in doc.get("aliases") or []]
    names = [osv_id, *aliases, *(str(u) for u in doc.get("upstream") or [])]
    cves = sorted({m for n in names for m in _CVE.findall(n)})
    malicious = any(n.startswith("MAL-") for n in (osv_id, *aliases))
    return Advisory(
        id=osv_id,
        aliases=aliases,
        cves=cves,
        kind="malicious" if malicious else "package",
        title=_title(doc, osv_id),
        severity="critical" if malicious else severity.of_record(doc),
        packages=_packages(doc),
        published=str(doc.get("published") or ""),
        modified=str(doc.get("modified") or ""),
        withdrawn=bool(doc.get("withdrawn")),
    )
