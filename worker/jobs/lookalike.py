"""Look-alike / phishing domains that copy this app's domain, found with dnstwist.

dnstwist generates typo and homoglyph permutations of the domain; we resolve them ourselves
(dnspython, under a time budget) and report the ones that are registered. Only DNS lookups of
those permutations, never a request to this app, so no SSRF guard is involved. A slow run keeps
what it resolved and says it was partial instead of losing everything.
Uses: dnstwist (Fuzzer), dnspython, core.config, worker.jobs.save, core.findings.
Used by: worker.jobs (lookalike).
"""

import logging
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from concurrent.futures import TimeoutError as FuturesTimeout
from dataclasses import dataclass
from types import ModuleType
from typing import Any

import dns.exception
import dns.resolver

from core.config import get_settings
from core.findings import Category, FindingIn, Severity
from worker.jobs.base import NO_SITE, JobContext, JobSkipped
from worker.jobs.save import save

log = logging.getLogger(__name__)

SOURCE = "lookalike"
# Whole run budget. The worker has one queue, so a look-alike run must not hold it for long.
_BUDGET_SECONDS = 150.0
# Lookups in flight. More than this and UDP answers start getting lost (measured: 64 in flight
# lost ~70% of answers, 16 lost ~8%). Unanswered names get a second, gentler pass.
_THREADS = 24
_RETRY_THREADS = 6
# Per try / per lookup. NXDOMAIN from a big resolver takes ~0.1 s; a lost packet is retried fast.
_DNS_TIMEOUT = 1.0
_DNS_LIFETIME = 3.0

# Fuzzers that make domains a person could mistake for yours. Left out: bitsquatting (hardware
# bit flips, not something a person misreads, and mostly unrelated real domains), subdomain
# (copy.cleared.com is really cleared.com, someone else's domain) and dictionary / tld-swap
# (they need word lists we don't ship). Homoglyph is cut to one swapped character below.
FUZZERS = (
    "addition",
    "cyrillic",
    "homoglyph",
    "hyphenation",
    "insertion",
    "omission",
    "plural",
    "repetition",
    "replacement",
    "transposition",
    "vowel-swap",
    "various",
)

# A name's records: {} = not registered, {"dns_ns": [...], ...} = registered, None = no answer.
Records = dict[str, list[str]]
Lookup = Callable[[str], Records | None]


@dataclass
class ScanResult:
    rows: list[dict[str, Any]]  # registered permutations only: fuzzer, domain, dns_* lists
    checked: int  # names that got a definite answer
    total: int

    @property
    def partial(self) -> bool:
        return self.checked < self.total


def _one_swap_fuzzer(dt: ModuleType) -> type:
    """dnstwist's homoglyph fuzzer swaps two characters, which for an 11-letter .com is ~6,700
    mostly unreadable variants (one such domain: 6,700 of 7,005). One swapped character (or one
    pair like rn/m) is what phishers register; this keeps those, ~120 for that domain."""

    class OneSwapFuzzer(dt.Fuzzer):  # type: ignore[name-defined,misc,unused-ignore]
        def _homoglyph(self) -> set[str]:
            ascii_ = getattr(self, "glyphs_ascii", None)
            by_tld = getattr(self, "glyphs_idn_by_tld", None)
            uni = getattr(self, "glyphs_unicode", None)
            if not isinstance(ascii_, dict) or not isinstance(by_tld, dict):
                return set(super()._homoglyph())  # unknown dnstwist version: its own fuzzer
            idn = by_tld.get(self.tld, uni or {})
            glyphs = {k: set(ascii_.get(k, ())) | set(idn.get(k, ())) for k in {*ascii_, *idn}}
            d = self.domain
            out: set[str] = set()
            for i, c in enumerate(d):
                for g in glyphs.get(c, ()):
                    out.add(d[:i] + g + d[i + 1 :])
            for i in range(len(d) - 1):
                win = d[i : i + 2]
                for c in {win[0], win[1], win}:
                    for g in glyphs.get(c, ()):
                        out.add(d[:i] + win.replace(c, g) + d[i + 2 :])
            out.discard(d)
            return out

    return OneSwapFuzzer


def permutations(domain: str, dt: ModuleType) -> dict[str, str]:
    """Look-alike name -> the fuzzer that made it (punycode names, original left out)."""
    fuzz = _one_swap_fuzzer(dt)(domain)
    fuzz.generate(fuzzers=list(FUZZERS))
    original = domain.lower().rstrip(".")
    out: dict[str, str] = {}
    for p in fuzz.domains:
        name = str(p.get("domain", "")).lower()
        # vowel-swap can give the original back (a -> a); dnstwist only hides that with *original.
        if name and name != original and p.get("fuzzer") != "*original":
            out[name] = str(p.get("fuzzer", ""))
    return out


def nameservers() -> list[str]:
    """Resolvers to ask. The server's own resolver was too slow for a few hundred lookups; big
    public resolvers answer NXDOMAIN fast. "system" uses the server's."""
    raw = get_settings().lookalike_nameservers.strip()
    if raw.lower() == "system":
        return []
    return [x.strip() for x in raw.split(",") if x.strip()]


def make_lookup(servers: list[str]) -> Lookup:
    """dnstwist's rule for "registered": the name has an NS, A, AAAA or MX record. NXDOMAIN is a
    definite no; a timeout is "don't know" (None), so it can be retried and counted as unchecked
    instead of silently passing as not registered."""
    resolver = dns.resolver.Resolver(configure=not servers)
    if servers:
        resolver.nameservers = list(servers)
    resolver.timeout = _DNS_TIMEOUT
    resolver.lifetime = _DNS_LIFETIME
    resolver.rotate = True

    def records(name: str, rtype: str) -> list[str]:
        try:
            answer = resolver.resolve(name, rtype, search=False)
        except dns.resolver.NoNameservers:
            return ["!ServFail"]  # delegated but broken: still registered (dnstwist does this too)
        except dns.exception.DNSException:  # NoAnswer, NXDOMAIN, timeout: nothing to add
            return []
        return sorted(str(r).split(" ")[-1].rstrip(".") for r in answer)

    def lookup(name: str) -> Records | None:
        try:
            ns = resolver.resolve(name, "NS", search=False)
            rec: Records = {"dns_ns": sorted(str(r).rstrip(".") for r in ns)}
        except dns.resolver.NXDOMAIN:
            return {}
        except dns.resolver.NoAnswer:
            rec = {}
        except dns.resolver.NoNameservers:
            rec = {"dns_ns": ["!ServFail"]}
        except dns.exception.DNSException:
            return None  # timeout or similar: no answer either way
        for key, rtype in (("dns_a", "A"), ("dns_aaaa", "AAAA"), ("dns_mx", "MX")):
            if key == "dns_mx" and "dns_ns" not in rec:
                continue  # like dnstwist: MX only for names with their own NS
            found = records(name, rtype)
            if found:
                rec[key] = found
        return rec

    return lookup


def _resolve(
    names: list[str], lookup: Lookup, threads: int, end: float, out: dict[str, Records | None]
) -> None:
    pool = ThreadPoolExecutor(max_workers=max(1, threads), thread_name_prefix="lookalike")
    futures = {pool.submit(lookup, n): n for n in names}
    try:
        for fut in as_completed(futures, timeout=max(0.0, end - time.monotonic())):
            try:
                out[futures[fut]] = fut.result()
            except Exception:  # noqa: BLE001 - one bad name mustn't lose the rest
                out[futures[fut]] = None
    except FuturesTimeout:
        pass  # budget spent: keep what's answered
    finally:
        # Names not started are dropped; ones in flight end on their own within _DNS_LIFETIME.
        pool.shutdown(wait=False, cancel_futures=True)


def scan_permutations(
    domain: str,
    *,
    dt: ModuleType,
    lookup: Lookup,
    budget: float = _BUDGET_SECONDS,
    threads: int = _THREADS,
    retry_threads: int = _RETRY_THREADS,
) -> ScanResult:
    """Resolve every look-alike of `domain` until done or `budget` seconds pass. Names that got
    no answer get one more, gentler pass. Whatever was resolved is returned; checked < total
    means part of the list never got a definite answer."""
    names = permutations(domain, dt)
    results: dict[str, Records | None] = {}
    end = time.monotonic() + budget
    todo = list(names)
    for workers in (threads, retry_threads):
        todo = [n for n in todo if results.get(n) is None]
        if not todo or time.monotonic() >= end:
            break
        _resolve(todo, lookup, workers, end, results)
    rows = [
        {"fuzzer": names[n], "domain": n, **rec}
        for n, rec in sorted(results.items())
        if rec  # {} = not registered, None = no answer
    ]
    checked = sum(1 for n in names if results.get(n) is not None)
    return ScanResult(rows=rows, checked=checked, total=len(names))


def parse_dnstwist(
    rows: Any, original: str, *, checked: int | None = None, total: int | None = None
) -> list[FindingIn]:
    """Turn registered permutation rows (dnstwist's shape: fuzzer, domain, dns_* lists) into
    findings. The original domain is never reported. Passing checked < total marks the result
    as partial (the time budget ran out)."""
    original = original.lower().lstrip(".")
    partial = checked is not None and total is not None and checked < total
    # One row per registered look-alike. A big domain can have 100+ parked permutations, so we
    # summarise into a single finding (one-per-domain was scan-spam) and surface the mail-capable
    # ones (an MX record = it can send email as you, the real phishing risk) first.
    hits: list[dict[str, object]] = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        domain = str(row.get("domain", "")).lower().strip()
        fuzzer = str(row.get("fuzzer", "")).lower()
        if not domain or domain == original or fuzzer in ("original", "*original"):
            continue
        if not (row.get("dns_a") or row.get("dns_aaaa") or row.get("dns_ns") or row.get("dns_mx")):
            continue
        hits.append({"domain": domain, "mail": _has_mx(row.get("dns_mx")), "fuzzer": fuzzer})
    part_note = (
        f" This run checked {checked} of {total} variants before its time ran out; the rest "
        "are checked on the next run."
        if partial
        else ""
    )
    if not hits:
        return [
            FindingIn(
                check_id=f"{SOURCE}.none",
                category=Category.security,
                severity=Severity.ok,
                title="No look-alike domains found",
                location=original,
                summary="No registered typo or homoglyph variants of your domain were found."
                + part_note,
            )
        ]
    with_mail = [h for h in hits if h["mail"]]
    # Mail-capable first, then the rest; cap the list kept in evidence.
    shown = sorted(hits, key=lambda h: (not h["mail"], str(h["domain"])))[:30]
    mail_note = (
        f" {len(with_mail)} of them can receive email (higher phishing risk)." if with_mail else ""
    )
    evidence: dict[str, Any] = {
        "count": len(hits),
        "with_mail": len(with_mail),
        "domains": [h["domain"] for h in shown],
    }
    if partial:
        evidence.update({"partial": True, "checked": checked, "total": total})
    return [
        FindingIn(
            check_id=f"{SOURCE}.registered",
            category=Category.security,
            severity=Severity.medium,
            title=f"{len(hits)} look-alike domain{'s' if len(hits) != 1 else ''} registered",
            location=original,
            summary=(
                f"{len(hits)} registered domains resemble {original} and could be used to phish "
                f"your users.{mail_note} Check who owns the ones that matter; consider a takedown "
                "or a defensive registration." + part_note
            ),
            evidence=evidence,
        )
    ]


def _has_mx(value: object) -> bool:
    # "!ServFail" means the lookup failed; that's not a mail server.
    if not isinstance(value, list):
        return bool(value)
    return any(isinstance(v, str) and v and not v.startswith("!") for v in value)


def _load_dnstwist() -> ModuleType | None:
    try:
        import dnstwist  # type: ignore[import-not-found,unused-ignore]
    except ImportError:
        return None
    return dnstwist


def run_lookalike(ctx: JobContext) -> None:
    if not ctx.app.host:
        raise JobSkipped(NO_SITE)
    domain = ctx.app.host.strip().lstrip(".")
    if not domain or domain.replace(".", "").isdigit():
        raise JobSkipped("lookalike needs a domain name, not an IP")
    dt = _load_dnstwist()
    if dt is None:
        raise JobSkipped("dnstwist is not installed in the worker")
    result = scan_permutations(domain, dt=dt, lookup=make_lookup(nameservers()))
    if result.total and result.checked == 0:
        # Nothing answered proves nothing; reading it as "none found" would close the issue.
        raise RuntimeError("no DNS answers for any look-alike domain (resolvers unreachable?)")
    if result.partial:
        log.warning(
            "lookalike for %s was partial: %d of %d checked", domain, result.checked, result.total
        )
    findings = parse_dnstwist(result.rows, domain, checked=result.checked, total=result.total)
    hit = next((f for f in findings if f.check_id != f"{SOURCE}.none"), None)
    data = {
        "domain": domain,
        "lookalikes": int(hit.evidence.get("count", 0)) if hit else 0,
        "checked": result.checked,
        "total": result.total,
        "partial": result.partial,
    }
    # A partial run can't prove a look-alike is gone, so it never closes an open issue.
    save(ctx, SOURCE, findings, data, keep_open=(lambda _f: True) if result.partial else None)
