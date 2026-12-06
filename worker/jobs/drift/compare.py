"""Compares one look at an app (worker.jobs.drift.read.Reading) with what the last look left
behind, and returns the changes plus the state to keep. Pure: no network, no database.

A part seen for the first time is the baseline and makes no row. A part that wasn't read keeps its
old state, so a failed read is never a change. Values that rotate by design don't flood:
- Addresses (A, AAAA): behind a CNAME they are the provider's business and stay quiet. Without one,
  an address in a network range seen before is quiet, a new range next to known ones is info, and
  a move of every address to ranges never seen is notable, but only after the answer held still
  for STEADY_LOOKS looks (a load balancer that keeps rotating never looks like a move).
- Certificate: one seen before is quiet (two certificates served in turn), a new one from an
  issuer seen before is "renewed" (info), an issuer never seen is notable.
- Headers: a CSP nonce is masked when read. Removed is notable, added or changed is info.
- Own scripts: one info row per look however many files a deploy changed. A file that changes on
  QUIET_STREAK looks in a row (made per request) goes quiet until it holds still.
- Third-party scripts: an address seen before is quiet, a new one from a known host is info, a
  host never seen is notable. A script that left makes no row.
"Seen before" means within POOL_DAYS.

Uses: the standard library, worker.jobs.drift (read, scripts). Used by: worker.jobs.drift.run.
"""

import copy
import ipaddress
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from worker.jobs.drift.read import Reading
from worker.jobs.drift.scripts import MASK, host_of, slot

INFO = "info"
NOTABLE = "medium"  # the feed's severity for a change worth an alert
POOL_DAYS = 180
POOL_CAP = 500
STEADY_LOOKS = 24
QUIET_STREAK = 3
MAX_CHANGES = 20  # rows one look may write for one app
MAX_NEW_HOSTS = 5
MAX_VALUE = 2000
SHORT_HASH = 12
NONE = "none"
OTHER_RECORDS = {"CNAME": NOTABLE, "MX": NOTABLE, "NS": NOTABLE, "TXT": INFO}

State = dict[str, Any]


@dataclass(frozen=True)
class Change:
    part: str  # dns, certificate, headers or scripts
    severity: str
    title: str
    old: str
    new: str


def _lines(values: list[str] | set[str]) -> str:
    return "\n".join(sorted(values))[:MAX_VALUE] or NONE


class Seen:
    """Values met before, each with when it was last met."""

    def __init__(self, pools: dict[str, dict[str, str]], now: datetime) -> None:
        self.pools = pools
        self.stamp = now.isoformat()
        self.cutoff = (now - timedelta(days=POOL_DAYS)).isoformat()

    def known(self, pool: str) -> set[str]:
        return set(self.pools.get(pool, {}))

    def note(self, pool: str, values: set[str] | list[str]) -> None:
        self.pools.setdefault(pool, {}).update(dict.fromkeys(values, self.stamp))

    def prune(self) -> None:
        for name, pool in self.pools.items():
            fresh = sorted(((at, v) for v, at in pool.items() if at >= self.cutoff), reverse=True)
            self.pools[name] = {v: at for at, v in fresh[:POOL_CAP]}


def _network(address: str) -> str:
    ip = ipaddress.ip_address(address)
    prefix = 16 if ip.version == 4 else 32
    return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))


def _addresses(
    rtype: str, old: list[str], new: list[str], behind_cname: bool, steady: int, seen: Seen
) -> Change | None:
    pool = f"net.{rtype}"
    known = seen.known(pool)
    networks = {_network(a) for a in new}
    seen.note(pool, networks)
    if old == new:
        return None
    if not old or not new:
        word = "added" if new else "removed"
        return Change("dns", INFO, f"DNS {rtype} records {word}", _lines(old), _lines(new))
    if behind_cname or networks <= known:
        return None
    if networks & known or steady < STEADY_LOOKS:
        title = f"DNS {rtype} records: new address range"
        return Change("dns", INFO, title, _lines(old), _lines(new))
    title = f"DNS {rtype} records moved to a new network"
    return Change("dns", NOTABLE, title, _lines(old), _lines(new))


def _spf(values: list[str]) -> set[str]:
    return {v for v in values if v.lower().startswith("v=spf1")}


def _records(rtype: str, old: list[str], new: list[str]) -> Change | None:
    if old == new:
        return None
    if rtype == "TXT" and _spf(old) != _spf(new):
        return Change("dns", NOTABLE, "SPF record changed", _lines(_spf(old)), _lines(_spf(new)))
    title = f"DNS {rtype} records changed"
    return Change("dns", OTHER_RECORDS[rtype], title, _lines(old), _lines(new))


def _dns(state: State, reading: Reading, seen: Seen) -> list[Change]:
    old_dns: dict[str, list[str]] = state.setdefault("dns", {})
    steady: dict[str, int] = state.setdefault("steady", {})
    behind_cname = bool(reading.dns.get("CNAME", old_dns.get("CNAME")))
    out: list[Change | None] = []
    for rtype, new in reading.dns.items():
        old = old_dns.get(rtype)
        if rtype in ("A", "AAAA"):
            if old is None:
                seen.note(f"net.{rtype}", {_network(a) for a in new})
            else:
                looks = steady.get(rtype, 0)
                out.append(_addresses(rtype, old, new, behind_cname, looks, seen))
            steady[rtype] = steady.get(rtype, 0) + 1 if old == new else 0
        elif old is not None:
            out.append(_records(rtype, old, new))
        old_dns[rtype] = new
    return [c for c in out if c is not None]


def _day(iso: str) -> str:
    return iso[:10]


def _certificate(state: State, reading: Reading, seen: Seen) -> list[Change]:
    new = reading.certificate
    if new is None:
        return []
    old = state.get("certificate")
    known_prints, known_issuers = seen.known("certificate"), seen.known("issuer")
    seen.note("certificate", [new["fingerprint"]])
    seen.note("issuer", [new["issuer"]])
    state["certificate"] = new
    if old is None or old["fingerprint"] == new["fingerprint"]:
        return []
    if new["issuer"] != old["issuer"] and new["issuer"] not in known_issuers:
        title = "Certificate issuer changed"
        return [Change("certificate", NOTABLE, title, old["issuer"], new["issuer"])]
    if new["fingerprint"] in known_prints:
        return []
    if old["names"] != new["names"]:
        title = "Certificate replaced, covering other names"
        return [Change("certificate", INFO, title, _lines(old["names"]), _lines(new["names"]))]
    expires = "{}, expires {}"
    return [
        Change(
            "certificate",
            INFO,
            "Certificate renewed",
            expires.format(old["issuer"], _day(old["not_after"])),
            expires.format(new["issuer"], _day(new["not_after"])),
        )
    ]


def _named(headers: dict[str, str], names: set[str]) -> str:
    return _lines([f"{n}: {headers[n]}" for n in names])


def _headers(state: State, reading: Reading) -> list[Change]:
    new = reading.headers
    if new is None:
        return []
    old = state.get("headers")
    state["headers"] = new
    if old is None:
        return []
    out: list[Change] = []
    removed, added = old.keys() - new.keys(), new.keys() - old.keys()
    if removed:
        title = f"Security header removed: {', '.join(sorted(removed))}"
        out.append(Change("headers", NOTABLE, title[:255], _named(old, removed), NONE))
    if added:
        title = f"Security header added: {', '.join(sorted(added))}"
        out.append(Change("headers", INFO, title[:255], NONE, _named(new, added)))
    for name in sorted(old.keys() & new.keys()):
        if old[name] != new[name]:
            out.append(
                Change("headers", INFO, f"Security header changed: {name}", old[name], new[name])
            )
    return out


def _by_slot(own: dict[str, Any]) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for url, entry in own.items():
        out.setdefault(slot(url), {})[url] = entry["hash"]
    return out


def _differs(old: dict[str, str], new: dict[str, str]) -> bool:
    """Other addresses in the slot, or the same address with other content. A hash that wasn't
    read on one side says nothing."""
    if old.keys() != new.keys():
        return True
    return any(old[u] and new[u] and old[u] != new[u] for u in new)


def _files(files: dict[str, str]) -> list[str]:
    def line(url: str, digest: str) -> str:
        parts = urlsplit(url)
        name = parts.path + (f"?{parts.query}" if parts.query else "")
        return f"{name} {digest[:SHORT_HASH]}".strip()

    return [line(url, digest) for url, digest in files.items()]


def _own_scripts(state: State, urls: list[str], reading: Reading, seen: Seen) -> Change | None:
    old_own: dict[str, Any] = state.get("own", {})
    empty = {"hash": "", "at": ""}
    new_own = {
        url: {"hash": reading.hashes[url], "at": seen.stamp}
        if url in reading.hashes
        else old_own.get(url, empty)
        for url in urls
    }
    state["own"] = new_own
    streak: dict[str, int] = state.setdefault("streak", {})
    old_slots, new_slots = _by_slot(old_own), _by_slot(new_own)
    before: dict[str, str] = {}
    after: dict[str, str] = {}
    for name in sorted(old_slots.keys() | new_slots.keys()):
        old, new = old_slots.get(name, {}), new_slots.get(name, {})
        if _differs(old, new):
            streak[name] = streak.get(name, 0) + 1
            if streak[name] < QUIET_STREAK:
                before.update(old)
                after.update(new)
        elif MASK in name or any(u in reading.hashes for u in new):
            streak.pop(name, None)  # looked at and the same: it holds still again
    for name in [n for n in streak if n not in old_slots and n not in new_slots]:
        del streak[name]
    if not before and not after:
        return None
    count = max(len(before), len(after))
    title = f"The app's own scripts changed: {count} file{'s' if count != 1 else ''}"
    return Change("scripts", INFO, title, _lines(_files(before)), _lines(_files(after)))


def _third_party(urls: list[str], baseline: bool, seen: Seen) -> list[Change]:
    known_slots, known_hosts = seen.known("third"), seen.known("host")
    seen.note("third", [slot(u) for u in urls])
    seen.note("host", [host_of(u) for u in urls])
    if baseline:
        return []
    new_hosts: dict[str, list[str]] = {}
    known_host: list[str] = []
    for url in urls:
        if slot(url) in known_slots:
            continue
        host = host_of(url)
        if host in known_hosts:
            known_host.append(url)
        else:
            new_hosts.setdefault(host, []).append(url)
    out = [
        Change("scripts", NOTABLE, f"New third-party script from {host}"[:255], NONE, _lines(found))
        for host, found in sorted(new_hosts.items())[:MAX_NEW_HOSTS]
    ]
    rest = [u for _, found in sorted(new_hosts.items())[MAX_NEW_HOSTS:] for u in found]
    if rest:
        title = "New third-party scripts from more new hosts"
        out.append(Change("scripts", NOTABLE, title, NONE, _lines(rest)))
    if known_host:
        title = "New third-party script from a known host"
        out.append(Change("scripts", INFO, title, NONE, _lines(known_host)))
    return out


def _scripts(state: State, reading: Reading, seen: Seen) -> list[Change]:
    if reading.scripts is None:
        return []
    baseline = "own" not in state
    own = _own_scripts(state, reading.scripts["own"], reading, seen)
    third = _third_party(reading.scripts["third"], baseline, seen)
    if baseline:
        state["streak"] = {}  # a first list isn't a change to count
        return []
    return third if own is None else [*third, own]


def compare(state: State, reading: Reading, now: datetime) -> tuple[list[Change], State]:
    """The changes this look found, and the state for the next one. `state` isn't touched."""
    new = copy.deepcopy(state)
    seen = Seen(new.setdefault("seen", {}), now)
    seen.prune()  # what wasn't met for POOL_DAYS is new again
    changes = [
        *_dns(new, reading, seen),
        *_certificate(new, reading, seen),
        *_headers(new, reading),
        *_scripts(new, reading, seen),
    ]
    seen.prune()
    return changes[:MAX_CHANGES], new
