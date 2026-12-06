"""Dangling DNS: follow each host's CNAME chain with plain DNS lookups and flag a chain whose last
name doesn't exist (NXDOMAIN), a record left behind after the service it pointed at was removed.
DNS lookups only, never a request to any host, so the SSRF guard isn't involved. A SERVFAIL or a
timeout is "couldn't check", never "fine": those hosts keep their older findings open. The same
pass notes where each name ends up (the chain's last name and its addresses), for the map.
Uses: dnspython, core.findings, worker.cancel.
Used by: worker.jobs (attack_surface, surface_names).
"""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from concurrent.futures import TimeoutError as FuturesTimeout
from dataclasses import dataclass, field
from typing import Any

import dns.exception
import dns.resolver

from core.findings import Category, FindingIn, Severity
from worker import cancel

CHECK_ID = "surface.dangling_cname"
MAX_HOSTS = 200
MAX_HOPS = 8
THREADS = 4  # a few lookups at a time
DNS_TIMEOUT = 2.0  # per try
DNS_LIFETIME = 4.0  # per lookup, retries included
BUDGET_SECONDS = 60.0  # whole run; hosts not answered by then count as unchecked

# One CNAME lookup's answer: ("cname", target), ("end", "") = the name exists and isn't a CNAME,
# ("nxdomain", "") = the name doesn't exist, ("unknown", why) = SERVFAIL, timeout or similar.
Step = tuple[str, str]
Lookup = Callable[[str], Step]
# A name's addresses (A, then AAAA); empty when it has none or the lookup failed.
Resolve = Callable[[str], list[str]]
MAX_ADDRESSES = 4


@dataclass
class HostCheck:
    host: str
    chain: list[str]  # the host, then each CNAME target in order
    state: str  # "ok", "dangling" or "unknown"
    reason: str = ""
    exists: bool = True  # False: the host itself is NXDOMAIN (an old name from a certificate log)
    addresses: list[str] = field(default_factory=list)  # of the chain's last name


@dataclass
class DanglingResult:
    findings: list[FindingIn] = field(default_factory=list)
    checked: set[str] = field(default_factory=set)  # hosts that got a definite answer
    unchecked: list[str] = field(default_factory=list)  # failed lookups, over the cap or budget
    hosts: dict[str, HostCheck] = field(default_factory=dict)  # every host that got an answer

    def keep_open(self) -> Callable[[Any], bool]:
        """For save(): an older dangling finding stays open unless its host got a definite answer
        this run. A host missing from this run's list (crt.sh failed, over the cap) was never
        looked at, so its finding stays open too; only a definite answer closes one."""
        checked = set(self.checked)
        return lambda f: f.check_id == CHECK_ID and f.location not in checked

    def meta(self) -> dict[str, int]:
        return {
            "checked": len(self.checked),
            "unchecked": len(self.unchecked),
            "dangling": len(self.findings),
        }


def make_lookup(timeout: float = DNS_TIMEOUT, lifetime: float = DNS_LIFETIME) -> Lookup:
    """Ask the server's resolver for one name's CNAME record. NoAnswer means the name exists
    without a CNAME (the end of the chain); only a real NXDOMAIN counts as "doesn't exist"."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = lifetime

    def lookup(name: str) -> Step:
        try:
            answer = resolver.resolve(name, "CNAME", search=False)
        except dns.resolver.NXDOMAIN:
            return ("nxdomain", "")
        except dns.resolver.NoAnswer:
            return ("end", "")
        except dns.resolver.NoNameservers:
            return ("unknown", "SERVFAIL")
        except dns.exception.Timeout:
            return ("unknown", "timeout")
        except dns.exception.DNSException as exc:
            return ("unknown", type(exc).__name__)
        for rdata in answer:
            return ("cname", str(rdata.target).rstrip(".").lower())
        return ("end", "")

    return lookup


def make_resolve(timeout: float = DNS_TIMEOUT, lifetime: float = DNS_LIFETIME) -> Resolve:
    """Ask the server's resolver for one name's addresses. Any failure is an empty list: an
    address is only ever shown, never used to decide a finding."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = lifetime

    def resolve(name: str) -> list[str]:
        out: list[str] = []
        for kind in ("A", "AAAA"):
            try:
                out += [str(rdata) for rdata in resolver.resolve(name, kind, search=False)]
            except dns.exception.DNSException:
                continue
        return out[:MAX_ADDRESSES]

    return resolve


def follow(host: str, lookup: Lookup, resolve: Resolve | None = None) -> HostCheck:
    """Walk host's CNAME chain. Dangling only when a CNAME's target is NXDOMAIN: a host that doesn't
    exist itself (an old name from a certificate log) has no record left to remove. With resolve,
    a chain that ends in a real name also gets that name's addresses."""
    chain = [host]
    for _ in range(MAX_HOPS):
        kind, value = lookup(chain[-1])
        if kind == "cname":
            if value in chain:
                return HostCheck(host, chain + [value], "ok", "CNAME loop")
            chain.append(value)
            continue
        if kind == "end":
            addresses = resolve(chain[-1]) if resolve else []
            return HostCheck(host, chain, "ok", addresses=addresses)
        if kind == "nxdomain":
            if len(chain) > 1:
                return HostCheck(host, chain, "dangling")
            return HostCheck(host, chain, "ok", exists=False)
        return HostCheck(host, chain, "unknown", value or "no answer")
    return HostCheck(host, chain, "unknown", f"CNAME chain longer than {MAX_HOPS}")


NXDOMAIN_TEXT = "target does not exist (NXDOMAIN)"


def _finding(c: HostCheck) -> FindingIn:
    target = c.chain[-1]
    return FindingIn(
        check_id=CHECK_ID,
        category=Category.security,
        severity=Severity.medium,
        title=f"{c.host} points at a name that doesn't exist",
        location=c.host,
        summary=(
            f"This host's CNAME record points at {target}, which doesn't exist. That is usually a "
            "record left behind after a service was removed. Whoever can register or claim that "
            "name could serve their own pages on your subdomain."
        ),
        evidence={"cname_chain": c.chain, "target": target, "answer": NXDOMAIN_TEXT},
        fix="Delete the record, or point it at a service you still run.",
    )


def check_hosts(
    hosts: list[str],
    *,
    lookup: Lookup | None = None,
    resolve: Resolve | None = None,
    budget: float = BUDGET_SECONDS,
    threads: int = THREADS,
) -> DanglingResult:
    """Check up to MAX_HOSTS hosts (deduped, in the order given), a few at a time, within budget
    seconds. Stops at once when the scan is cancelled (cancel.check raises)."""
    names = list(dict.fromkeys(h.strip().lower().rstrip(".") for h in hosts if h.strip()))
    todo, over = names[:MAX_HOSTS], names[MAX_HOSTS:]
    out = DanglingResult(unchecked=list(over))
    if not todo:
        return out
    look = lookup or make_lookup()
    # Tests that fake the CNAME lookup get no real address lookups either.
    addresses = resolve or (make_resolve() if lookup is None else None)
    done: dict[str, HostCheck] = {}
    pool = ThreadPoolExecutor(max_workers=max(1, threads), thread_name_prefix="dangling-dns")
    futures = {pool.submit(follow, h, look, addresses): h for h in todo}
    try:
        for fut in as_completed(futures, timeout=budget):
            cancel.check()
            host = futures[fut]
            try:
                done[host] = fut.result()
            except Exception:  # noqa: BLE001 - one bad host mustn't lose the rest
                done[host] = HostCheck(host, [host], "unknown", "lookup failed")
    except FuturesTimeout:
        pass  # budget spent: what didn't answer is unchecked
    finally:
        # Lookups not started are dropped; ones in flight end on their own within DNS_LIFETIME.
        pool.shutdown(wait=False, cancel_futures=True)
    for host in todo:
        c = done.get(host)
        if c is None or c.state == "unknown":
            out.unchecked.append(host)
            continue
        out.checked.add(host)
        out.hosts[host] = c
        if c.state == "dangling":
            out.findings.append(_finding(c))
    return out
