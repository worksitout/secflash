"""The list of malware and phishing addresses the site content watch compares an app's host with.
The whole list is downloaded to this server (on the threat sync's timer, from SITE_LIST_URL in
.env; empty means no list) and only its host names are kept, in listed_hosts. The compare is a
local lookup: no request about an app ever leaves the box. A failed download keeps the last list
and shows on the feed's row (threat_feeds "site_list"); the address can hold the list's access
key, so it is never logged or put in an error.

Reads three shapes, one entry per line, "#" lines skipped: a hosts file ("127.0.0.1 bad.example"),
plain addresses ("http://bad.example/x.exe"), and CSV rows with an address in them (URLhaus's
dumps).

Uses: httpx, core.config, app.models (ListedHost, ThreatFeed). Used by: worker.jobs.threats.run
(the download), worker.jobs.site_watch.run (the lookup), app.services.threats (the feed's label).
"""

import re
from collections.abc import Iterable
from datetime import datetime
from urllib.parse import urlsplit

import httpx
from sqlalchemy import delete, insert, select
from sqlalchemy.orm import Session

from app.models import ListedHost, ThreatFeed
from core.config import get_settings

FEED = "site_list"
FEED_LABEL = "The list of malware addresses"
MAX_BYTES = 40_000_000  # URLhaus's full dump is well under this; a larger answer is not the list
MAX_HOSTS = 500_000
INSERT_ROWS = 5000
NO_LIST, OK, UNREAD = "none", "ok", "unread"

_ADDRESS = re.compile(r"https?://[^\s\"',<>]+", re.I)
_NAME = re.compile(r"(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}")
_NOT_HOSTS = frozenset({"localhost", "localhost.localdomain", "broadcasthost", "local"})


class ListUnread(Exception):
    """The list couldn't be downloaded or read; the message never holds its address."""


def list_url() -> str:
    return get_settings().site_list_url.strip()


def list_name() -> str:
    """What the finding calls the list: URLhaus for abuse.ch's, else the host it comes from."""
    host = (urlsplit(list_url()).hostname or "").lower()
    return "URLhaus" if host.endswith("abuse.ch") else host or "configured"


def hosts_in(line: str) -> Iterable[str]:
    """The host names one line of the list names."""
    line = line.strip()
    if not line or line[0] in "#;!":
        return
    address = _ADDRESS.search(line)
    if address:  # the first one: a CSV row's later columns link back to the list itself
        try:
            host = (urlsplit(address.group(0)).hostname or "").lower().rstrip(".")
        except ValueError:
            return
        if host and host not in _NOT_HOSTS:
            yield host
        return
    parts = line.split()
    if len(parts) <= 2:  # "bad.example" or "127.0.0.1 bad.example"
        name = parts[-1].lower().rstrip(".")
        if name not in _NOT_HOSTS and _NAME.fullmatch(name):
            yield name


def _download(client: httpx.Client, etag: str) -> tuple[set[str], str] | None:
    """The list's hosts and its new validator, or None when it hasn't changed."""
    headers = {"If-None-Match": etag} if etag else {}
    hosts: set[str] = set()
    size = 0
    try:
        with client.stream("GET", list_url(), headers=headers) as r:
            if r.status_code == 304:
                return None
            if r.status_code != 200:
                raise ListUnread(f"The list's server answered {r.status_code}.")
            for line in r.iter_lines():
                size += len(line) + 1
                if size > MAX_BYTES or len(hosts) > MAX_HOSTS:
                    raise ListUnread("The download is larger than the list should be.")
                hosts.update(hosts_in(line))
            new_etag = r.headers.get("etag", "")[:255]
    except httpx.HTTPError as exc:
        # The exception's text names the address, which can hold the key: only its kind is kept.
        raise ListUnread(f"The download failed ({type(exc).__name__}).") from None
    if not hosts:
        raise ListUnread("Nothing in the download reads as an address.")
    return hosts, new_etag


def _feed(db: Session) -> ThreatFeed:
    row = db.get(ThreatFeed, FEED)
    if row is None:
        row = ThreatFeed(name=FEED, status="ok", error="", cursor="", etag="", data={})
        row.behind, row.seeded = False, False
        db.add(row)
        db.flush()
    return row


def refresh(db: Session, client: httpx.Client, now: datetime) -> None:
    """Download the list and replace the stored hosts with it. With no address set, the stored
    list and the feed's row go: an old list would keep saying "listed" for good."""
    if not list_url():
        db.execute(delete(ListedHost))
        db.execute(delete(ThreatFeed).where(ThreatFeed.name == FEED))
        db.commit()
        return
    feed = _feed(db)
    feed.checked_at = now
    try:
        got = _download(client, feed.etag if feed.seeded else "")
    except ListUnread as exc:
        feed.status, feed.error = "failed", str(exc)[:500]
        db.commit()
        return
    if got is not None:
        hosts, feed.etag = got
        db.execute(delete(ListedHost))
        rows = [{"host": h[:255]} for h in sorted(hosts)]
        for start in range(0, len(rows), INSERT_ROWS):
            db.execute(insert(ListedHost), rows[start : start + INSERT_ROWS])
        feed.data = {"hosts": len(rows), "name": list_name()}
    feed.status, feed.error, feed.ok_at, feed.seeded = "ok", "", now, True
    db.commit()


def state(db: Session) -> tuple[str, ThreatFeed | None]:
    """Whether the list can be compared with now: NO_LIST (none set up), UNREAD (set up, but
    never downloaded, or the last download failed) or OK, and the feed's row."""
    if not list_url():
        return NO_LIST, None
    feed = db.get(ThreatFeed, FEED)
    if feed is None or not feed.seeded or feed.status != "ok":
        return UNREAD, feed
    return OK, feed


def listed_as(db: Session, host: str) -> str:
    """The name the host is on the list under (itself, or with or without "www."), or ""."""
    host = host.lower().rstrip(".")
    if not host:
        return ""
    names = {host, host.removeprefix("www."), f"www.{host.removeprefix('www.')}"}
    return db.scalar(select(ListedHost.host).where(ListedHost.host.in_(names)).limit(1)) or ""
