"""Subdomain takeover: run Nuclei's `takeover` templates on the subdomains the attack surface check
found, so a host still pointing at a service nobody claims shows up (SF-SEC-308). The templates are
the upstream ones: we keep no fingerprint table of our own. Part of the attack_surface job, so it
waits its turn as a heavy job.

Each host passes the SSRF guard first (rule 14); a blocked one never reaches Nuclei. At most
MAX_HOSTS hosts, live ones first, and TIMEOUT seconds at Nuclei's 10 requests a second, so one run
sends at most 6,000 requests however many subdomains there are. The app's own address is left out:
the exposed-files check already runs this tag there. Only a finished run closes an older finding,
and only for a host it looked at or whose name DNS says is gone.
Uses: core.findings, core.targets, worker.cancel, worker.jobs.security.nuclei.
Used by: worker.jobs.attack_surface.
"""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from core.findings import SEVERITY_RANK, Category, FindingIn, Severity
from core.targets import TargetBlocked, TargetUnresolvable, check_url_resolved
from worker import cancel
from worker.jobs.security.nuclei import (
    NucleiRun,
    execute,
    parse_nuclei,
    takeover_command,
    unavailable,
)

CHECK_ID = "surface.takeover"
MAX_HOSTS = 200
TIMEOUT = 600
THREADS = 8  # DNS lookups at a time while guarding the list
FIX = "Delete the DNS record, or claim the service again and keep it."


@dataclass
class TakeoverResult:
    state: str  # "ran", "timed out", "not installed", "no subdomains", ...
    findings: list[FindingIn] = field(default_factory=list)
    checked: set[str] = field(default_factory=set)  # hosts this run can vouch for
    blocked: list[str] = field(default_factory=list)  # refused by the guard
    over: list[str] = field(default_factory=list)  # past MAX_HOSTS

    def keep_open(self) -> Callable[[Any], bool]:
        """For save(): an older takeover finding stays open unless this run vouches for its host."""
        checked = set(self.checked)
        return lambda f: f.check_id == CHECK_ID and f.location not in checked

    def meta(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "checked": len(self.checked),
            "blocked": len(self.blocked),
            "over_cap": len(self.over),
            "found": len(self.findings),
        }


def pick_hosts(
    hosts: list[str], app_host: str, live: list[dict[str, Any]]
) -> tuple[list[str], list[str]]:
    """(hosts to check, hosts over the cap): every subdomain but the app's own address, live hosts
    first."""
    own = app_host.lower()
    live_first = sorted(set(hosts), key=lambda h: (h not in {r["host"] for r in live}, h))
    todo = [h for h in live_first if h != own]
    return todo[:MAX_HOSTS], todo[MAX_HOSTS:]


def _guard_one(host: str, ports: list[int]) -> str:
    try:
        check_url_resolved(f"https://{host}/", ports)
    except TargetUnresolvable:
        return "unresolved"
    except TargetBlocked:
        return "blocked"
    return "ok"


def guard_hosts(
    hosts: list[str], ports: list[int], dns_answered: set[str]
) -> tuple[list[str], set[str], list[str]]:
    """(hosts Nuclei may reach, hosts that are gone, hosts the guard refused). A name that won't
    resolve can't go to Nuclei; it counts as gone only when the DNS check got a definite answer
    for it, because a failed lookup proves nothing."""
    with ThreadPoolExecutor(max_workers=THREADS) as pool:
        states = list(pool.map(lambda h: _guard_one(h, ports), hosts))
    ok = [h for h, s in zip(hosts, states, strict=True) if s == "ok"]
    gone = {h for h, s in zip(hosts, states, strict=True) if s == "unresolved"} & dns_answered
    return ok, gone, [h for h, s in zip(hosts, states, strict=True) if s == "blocked"]


def _host_of(raw: str) -> tuple[str, str]:
    """A match's address as (host and port, host). Nuclei gives a URL, or a bare name for DNS."""
    parts = urlsplit(raw if "://" in raw else f"//{raw}")
    return parts.netloc.lower(), (parts.hostname or "").lower()


def to_findings(lines: list[str], hosts: list[str]) -> list[FindingIn]:
    """One finding per host, however many templates matched it. A match on a host that wasn't on
    the list is dropped: it isn't a subdomain we were asked about."""
    wanted = set(hosts)
    by_host: dict[str, list[FindingIn]] = {}
    for f in parse_nuclei(lines):
        netloc, name = _host_of(f.location)
        host = netloc if netloc in wanted else name
        if host in wanted:
            by_host.setdefault(host, []).append(f)
    out = []
    for host, hits in sorted(by_host.items()):
        top = max(hits, key=lambda f: SEVERITY_RANK[f.severity])
        out.append(
            FindingIn(
                check_id=CHECK_ID,
                category=Category.security,
                severity=top.severity,
                title=f"{host} can be taken over ({top.title})"[:500],
                location=host,
                summary=top.summary
                or "This subdomain points at a service that answers as if no one has claimed it.",
                evidence={
                    "templates": sorted({str(f.evidence.get("template")) for f in hits}),
                    "matched": top.location,
                    "tags": top.evidence.get("tags"),
                },
                fix=top.fix or FIX,
            )
        )
    return out


def _run(hosts: list[str]) -> NucleiRun:
    def build(templates: str, out_file: str, tmp: Path) -> list[str]:
        listing = tmp / "hosts.txt"
        listing.write_text("\n".join(hosts) + "\n", encoding="utf-8")
        return takeover_command(str(listing), templates, out_file)

    return execute(build, timeout=TIMEOUT, keep_partial=True)


def check_takeover(
    hosts: list[str],
    app_host: str,
    live: list[dict[str, Any]],
    ports: list[int],
    dns_answered: set[str],
) -> TakeoverResult:
    """Run the takeover templates on the app's subdomains. Nuclei missing, or a run that didn't
    finish, proves nothing: older findings stay open (keep_open) and nothing passes."""
    cancel.check()
    todo, over = pick_hosts(hosts, app_host, live)
    if not todo:
        return TakeoverResult("no subdomains", over=over)
    why = unavailable()
    if why:
        return TakeoverResult(why, over=over)
    ok, gone, blocked = guard_hosts(todo, ports, dns_answered)
    if not ok:
        return TakeoverResult("no host to reach", checked=gone, blocked=blocked, over=over)
    run = _run(ok)
    findings = to_findings(run.lines, ok)
    checked = gone | set(ok) if run.finished else set()
    # A pass has to cover the whole list: a host we couldn't reach or cut off proves nothing.
    if run.finished and not findings and len(checked) == len(todo) and not over:
        findings = [_passed(app_host)]
    return TakeoverResult(run.state, findings, checked, blocked, over)


def _passed(app_host: str) -> FindingIn:
    return FindingIn(
        check_id=CHECK_ID,
        category=Category.security,
        severity=Severity.ok,
        title="No subdomain looks open to takeover",
        location=app_host,
    )
