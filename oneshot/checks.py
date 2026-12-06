"""The one-shot scan's checks: which look-only check kinds (core.checks) run without the job queue,
and how each is run from the same functions the worker's job uses. Nothing is stored. A check that
can't run says why; it never counts as clean. A check is named as the full product names it,
unless that name mentions a tool this scan never runs (label_of). Every request to the site goes
through the SSRF guard (core.targets); attack-style and heavy checks are never in the list.

Uses: core (checks, codes, findings, targets, uptime), worker.jobs (dns_hygiene, email_dns,
host_blocks, tls, security.admin_panels, security.cors, security.exposed, security.headers).
Used by: oneshot.cli, oneshot.report.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

import dns.exception
import httpx

from core.checks import CHECKS
from core.codes import resolve
from core.findings import FindingIn
from core.targets import TargetBlocked, check_url_resolved, guarded_client, normalize_app_url
from core.uptime import has_domain
from worker.jobs import dns_hygiene, email_dns, tls
from worker.jobs.host_blocks import what, who
from worker.jobs.security.admin_panels import check_panels
from worker.jobs.security.cors import findings_for, probe
from worker.jobs.security.exposed import check_candidates
from worker.jobs.security.headers import check_http_redirect, look_at

RAN, PARTLY, COULD_NOT, SKIPPED = "ran", "partly", "could_not", "skipped"
# What read_expiry couldn't read, in plain words.
EXPIRY_PARTS = {
    "tls.": "the certificate (no connection)",
    "domain.": "the domain's expiry date (the registry gave none)",
}

# What a check hands back: its findings, and the parts it couldn't check in plain words.
Result = tuple[list[FindingIn], list[str]]


class CouldNot(Exception):
    """The check couldn't run. The message says why, in plain words."""


class NotApplicable(Exception):
    """The check has nothing to look at on this address."""


@dataclass(frozen=True)
class Target:
    url: str  # the origin, no trailing slash
    host: str
    ports: tuple[int, ...] = ()  # the port typed in the address, when it isn't 80 or 443


@dataclass
class CheckRun:
    kind: str
    status: str  # RAN, PARTLY, COULD_NOT or SKIPPED
    note: str = ""  # why it couldn't run or was skipped
    findings: list[FindingIn] = field(default_factory=list)
    unchecked: list[str] = field(default_factory=list)  # the parts a PARTLY run couldn't check


def make_target(raw: str) -> Target:
    """The site to scan from what the user typed. Raises TargetBlocked for an address the guard
    refuses (private, local, not http or https) or that doesn't resolve."""
    url, host, port = normalize_app_url(raw)
    ports = (port,) if port else ()
    check_url_resolved(url + "/", ports)
    return Target(url, host, ports)


def _need_domain(t: Target) -> None:
    if not has_domain(t.host) or ":" in t.host:
        raise NotApplicable("the address is not a domain name")


def _pinned(t: Target) -> httpx.Client:
    """A guarded client that can only reach the site's own host."""
    return guarded_client(t.ports, timeout=15, max_redirects=3, only_hosts=[t.host])


def _headers(t: Target) -> Result:
    with guarded_client(t.ports, timeout=20) as client:
        look = look_at(client, t.url + "/")
        if look.block is not None:
            raise CouldNot(f"{who(look.block)} answered with {what(look.block)}, not the page")
        found = list(look.findings)
        if t.url.startswith("https://"):
            extra = check_http_redirect(client, t.url + "/")
            if extra:
                found.append(extra)
    return found, []


def _tls(t: Target) -> Result:
    if not t.url.startswith("https://") and not has_domain(t.host):
        raise NotApplicable("no https address and no domain name")
    found, unchecked = tls.read_expiry(t.url, t.host, datetime.now(UTC))
    return found, [EXPIRY_PARTS[u] for u in unchecked]


def _email_dns(t: Target) -> Result:
    _need_domain(t)
    found, _ = email_dns.analyse(email_dns.mail_domain(t.host), email_dns.dns_lookup, [])
    return found, []


def _dns_hygiene(t: Target) -> Result:
    _need_domain(t)
    found, _, unchecked = dns_hygiene.analyse(
        t.host, dns_hygiene.dns_lookup, dns_hygiene.fetch_policy
    )
    codes = [resolve(cid, "email") for cid in unchecked]
    return found, [f"{c.code} {c.name}" for c in codes]


def _exposed(t: Target) -> Result:
    with guarded_client(t.ports, timeout=15) as client:
        found, _ = check_candidates(client, t.url)
    return found, []


def _admin_panels(t: Target) -> Result:
    with _pinned(t) as client:
        found, data = check_panels(client, t.url)
    if not data["asked"]:
        raise CouldNot("none of the admin addresses answered")
    return found, []


def _cors(t: Target) -> Result:
    with _pinned(t) as client:
        seen = probe(client, t.url + "/")
    if seen is None:
        raise CouldNot("the home page didn't answer")
    return findings_for(t.url, [seen]), []


@dataclass(frozen=True)
class Spec:
    kind: str  # a look-only kind from core.checks
    run: Callable[[Target], Result]
    # Asks the site's own pages: can't be judged when the home page didn't answer.
    needs_site: bool = False
    # What the same check does in the full product that it doesn't do here.
    less: str = ""
    # The check's name here, when the full product's (core.checks) names a tool not run here.
    label: str = ""


# The first one fetches the home page: when that fails, the other needs_site checks don't run.
SPECS: tuple[Spec, ...] = (
    Spec("headers", _headers, True, "home page only, no Mozilla Observatory grade"),
    Spec("tls", _tls, less="no SSL Labs grade"),
    Spec("email_dns", _email_dns, less="the usual DKIM selector names only, none of your own"),
    Spec("dns_hygiene", _dns_hygiene),
    Spec("exposed", _exposed, True, "no Nuclei templates", "Exposed files (own list)"),
    Spec("admin_panels", _admin_panels, True),
    Spec("cors", _cors, True, "home page only, not the API calls a page visit sees"),
)
KINDS = tuple(s.kind for s in SPECS)


def label_of(kind: str) -> str:
    """What this scan calls a check it runs: its own label, else the full product's."""
    own = next((s.label for s in SPECS if s.kind == kind), "")
    return own or CHECKS[kind].label


def not_run() -> list[str]:
    """The full product's check kinds this scan doesn't run."""
    return [k for k in CHECKS if k not in KINDS]


def _attempt(spec: Spec, t: Target) -> CheckRun:
    try:
        found, unchecked = spec.run(t)
    except NotApplicable as exc:
        return CheckRun(spec.kind, SKIPPED, str(exc))
    except CouldNot as exc:
        return CheckRun(spec.kind, COULD_NOT, str(exc))
    except TargetBlocked as exc:
        return CheckRun(spec.kind, COULD_NOT, f"the address guard refused it ({exc})")
    except httpx.HTTPError as exc:
        return CheckRun(spec.kind, COULD_NOT, f"the site didn't answer ({type(exc).__name__})")
    except (dns.exception.DNSException, OSError) as exc:
        return CheckRun(spec.kind, COULD_NOT, f"a lookup failed ({type(exc).__name__})")
    return CheckRun(spec.kind, PARTLY if unchecked else RAN, "", found, unchecked)


def scan(t: Target, progress: Callable[[str], None] = lambda _label: None) -> list[CheckRun]:
    """Run every one-shot check in order. progress gets each check's label as it starts."""
    runs: list[CheckRun] = []
    site_down = ""  # why the site's own pages can't be judged, once the home page failed
    for i, spec in enumerate(SPECS):
        if spec.needs_site and site_down:
            runs.append(CheckRun(spec.kind, COULD_NOT, site_down))
            continue
        progress(label_of(spec.kind))
        run = _attempt(spec, t)
        if i == 0 and run.status == COULD_NOT:
            site_down = run.note
        runs.append(run)
    return runs


def site_answered(runs: list[CheckRun]) -> bool:
    """Whether the home page could be fetched and judged (the first check ran)."""
    return runs[0].status != COULD_NOT
