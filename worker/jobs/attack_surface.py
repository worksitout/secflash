"""Attack surface: find the app's subdomains and, when the tooling is present, which are live, so
forgotten or non-production hosts show up. Subdomains come from crt.sh (free certificate
transparency, no key) and from the subfinder CLI if installed. Liveness uses the httpx CLI when
installed; without it the check still reports the inventory. Each host's CNAME chain is checked
for a target that doesn't exist (jobs.dangling_dns, DNS only), and every subdomain gets Nuclei's
takeover templates (jobs.takeover). Open ports and known CVEs per address come from Shodan's
InternetDB; where that may not be asked (core.cloud_mode: it is free for non-commercial use only)
SecFlash looks at the app's own address itself (jobs.surface_ports), ports only. The result keeps
where every name points (`names`, jobs.surface_names) and what each address showed (`looks`).
A name that shows the real address of one of your servers while the app sits behind a CDN is a
finding (jobs.surface_origin). Every name found goes on the domain's list, and names that weren't
on it are told in one alert (jobs.new_names).
Uses: httpx (InternetDB), subprocess (subfinder/httpx CLIs), app.services.surface_names,
core.findings, core.targets, core.cloud_mode, jobs.dangling_dns, jobs.new_names,
jobs.surface_certs (crt.sh), jobs.surface_names, jobs.surface_origin, jobs.surface_ports,
jobs.takeover, jobs.save.
Used by: worker.jobs (kind "attack_surface").
"""

import ipaddress
import json
import shutil
import socket
import subprocess  # noqa: S404 (fixed binaries, no shell)
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.services.surface_names import sources as surface_sources
from core import cloud_mode
from core.findings import Category, FindingIn, Severity
from core.targets import TargetBlocked, check_url_resolved
from worker.jobs import surface_names
from worker.jobs.base import JobContext, JobSkipped, site_of
from worker.jobs.dangling_dns import check_hosts
from worker.jobs.new_names import note_names
from worker.jobs.save import save
from worker.jobs.surface_certs import fetch_certs
from worker.jobs.surface_origin import origin_findings
from worker.jobs.surface_ports import look as own_look
from worker.jobs.takeover import check_takeover

SOURCE = "attack_surface"
# First-label names that usually mean a non-production host that shouldn't face the internet.
NONPROD = ("staging", "stage", "dev", "test", "uat", "qa", "preprod", "beta", "demo", "old")
MAX_HOSTS = 500
TIMEOUT = 180
INTERNETDB_URL = "https://internetdb.shodan.io/"
MAX_IP_LOOKUPS = 10
# Ports for services that usually should not face the internet (name shown in the finding).
RISKY_PORTS = {
    21: "FTP",
    23: "Telnet",
    445: "SMB",
    1433: "MSSQL",
    2375: "Docker API",
    3306: "MySQL",
    3389: "RDP",
    5432: "Postgres",
    5900: "VNC",
    5984: "CouchDB",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
    15672: "RabbitMQ",
    27017: "MongoDB",
    # AI and vector tools on their own default ports (the same four as the server audit names).
    6333: "Qdrant",
    7860: "Gradio",
    8888: "Jupyter",
    11434: "Ollama",
}
# What our own look tries: the sensitive ports, plus the usual ones beyond the web.
OWN_LOOK_PORTS = (*RISKY_PORTS, 22, 25, 8080, 8443)
HOLES_NOT_CHECKED = "Known holes in the software on this address are not checked here."


# Suffixes under which unrelated people own the names (multi-part country TLDs and hosting
# platforms). Widening an app on one of these to "the last two labels" would enumerate and probe
# other people's sites, so the registrable domain keeps one more label there.
SHARED_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp",
    "co.in", "co.za", "com.br", "com.mx", "com.tr", "com.cn", "com.hr",
    "github.io", "gitlab.io", "vercel.app", "netlify.app", "pages.dev", "workers.dev",
    "herokuapp.com", "onrender.com", "fly.dev", "web.app", "firebaseapp.com", "appspot.com",
    "azurewebsites.net", "cloudfront.net", "blogspot.com", "railway.app", "up.railway.app",
}  # fmt: skip


def _root_domain(host: str) -> str:
    """Registrable domain: drop a leading www and keep the last two labels, or three under a
    shared suffix (shop.co.uk, me.github.io). Not a full public-suffix list; the common cases."""
    host = host.strip().lower().removeprefix("www.")
    parts = host.split(".")
    keep = 3 if ".".join(parts[-2:]) in SHARED_SUFFIXES else 2
    return ".".join(parts[-keep:]) if len(parts) > keep else host


def probe_targets(hosts: list[str], allowed_ports: list[int]) -> list[str]:
    """Only hosts that pass the SSRF guard go to the liveness probe: a subdomain from a
    certificate log can point at a private or metadata address (rule 14)."""
    ok: list[str] = []
    for h in hosts:
        try:
            check_url_resolved(f"https://{h}/", allowed_ports)
        except TargetBlocked:
            continue
        ok.append(h)
    return ok


def parse_internetdb(body: str) -> dict[str, Any]:
    """Shodan's free InternetDB returns {ports, vulns, cpes, hostnames, tags} for an IP. Keep the
    open ports (ints) and the CVE list; tolerate junk."""
    try:
        d = json.loads(body or "{}")
    except (ValueError, TypeError):
        return {}
    if not isinstance(d, dict):
        return {}
    ports = sorted({p for p in d.get("ports", []) if isinstance(p, int)})
    vulns = [str(v) for v in d.get("vulns", []) if isinstance(v, str)]
    return {"ports": ports, "vulns": vulns}


def fetch_internetdb(ip: str) -> dict[str, Any]:
    """Look up an IP in Shodan's InternetDB (free, no key). 404 means Shodan has nothing on it (no
    exposure seen), which is a clean empty result. Fails soft to {}."""
    try:
        resp = httpx.get(INTERNETDB_URL + ip, timeout=10, headers={"User-Agent": "SecFlash"})
        if resp.status_code == 404:
            return {"ports": [], "vulns": []}
        resp.raise_for_status()
        return parse_internetdb(resp.text)
    except (httpx.HTTPError, ValueError):
        return {}


def _resolve_global(host: str) -> str | None:
    """Resolve a host to its IPv4 address, but only return it when it's a public (global) address —
    we never look up private/internal IPs in Shodan."""
    try:
        ip = socket.gethostbyname(host)
        return ip if ipaddress.ip_address(ip).is_global else None
    except (OSError, ValueError):
        return None


def _ip_findings(
    ip: str, host: str, data: dict[str, Any], seen_by: str = "Shodan"
) -> list[FindingIn]:
    """Open-port and known-CVE findings for one IP (from InternetDB, or ports only from our own
    look). Only notable ports are reported — 80/443 alone are normal — and sensitive services
    are flagged medium."""
    out: list[FindingIn] = []
    ports: list[int] = data.get("ports") or []
    vulns: list[str] = data.get("vulns") or []
    risky = {p: RISKY_PORTS[p] for p in ports if p in RISKY_PORTS}
    notable = [p for p in ports if p not in (80, 443)]
    if risky:
        out.append(
            FindingIn(
                check_id=f"surface.ports.{ip}",
                category=Category.security,
                severity=Severity.medium,
                title=f"Sensitive port(s) open on {host}: "
                + ", ".join(f"{p} ({n})" for p, n in risky.items()),
                location=host,
                summary=(
                    f"{seen_by} saw these ports open. Databases, caches, admin and remote-desktop "
                    "services should not be reachable from the internet."
                ),
                evidence={"ip": ip, "ports": ports, "sensitive": risky},
                fix="Close them at the firewall, or bind them to localhost or a private network.",
            )
        )
    elif notable:
        out.append(
            FindingIn(
                check_id=f"surface.ports.{ip}",
                category=Category.security,
                severity=Severity.info,
                title=f"Open ports on {host} beyond the web: {', '.join(map(str, notable))}",
                location=host,
                summary=f"Open ports {seen_by} saw for this host, besides 80/443.",
                evidence={"ip": ip, "ports": ports},
            )
        )
    if vulns:
        out.append(
            FindingIn(
                check_id=f"surface.cve.{ip}",
                category=Category.security,
                severity=Severity.medium,
                title=f"{len(vulns)} known CVE(s) flagged for {host}",
                location=host,
                summary=(
                    "Shodan's InternetDB lists CVEs for the software versions it saw on this host. "
                    "Confirm each applies to your setup before acting."
                ),
                evidence={"ip": ip, "cves": vulns[:50]},
                fix="Update the affected software to a patched version.",
            )
        )
    return out


def parse_subfinder(text: str) -> list[str]:
    """subfinder -silent prints one host per line."""
    out: list[str] = []
    seen: set[str] = set()
    for line in text.splitlines():
        h = line.strip().lower()
        if h and h not in seen:
            seen.add(h)
            out.append(h)
    return out[:MAX_HOSTS]


def parse_httpx(jsonl: str) -> list[dict[str, Any]]:
    """httpx -json prints one JSON object per line for each live host."""
    out: list[dict[str, Any]] = []
    for raw in jsonl.splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        host = str(r.get("input") or r.get("host") or "")
        if not host:
            continue
        out.append(
            {
                "host": host,
                "url": r.get("url"),
                "status": r.get("status_code") or r.get("status-code"),
                "webserver": r.get("webserver"),
                "title": r.get("title"),
            }
        )
    return out


def _nonprod_label(host: str) -> str | None:
    label = host.split(".")[0]
    for n in NONPROD:
        if label == n or label.startswith(n + "-"):
            return n
    return None


def _shodan_looks(
    app_host: str, hosts: list[str], live: list[dict[str, Any]]
) -> list[tuple[str, str, dict[str, Any]]]:
    """(ip, host, InternetDB's answer) for the app host plus the live hosts (or, with no
    liveness, the first few discovered), one public IP each."""
    candidates = [app_host] + ([r["host"] for r in live] if live else hosts[:9])
    by_ip: dict[str, str] = {}
    for h in candidates:
        if len(by_ip) >= MAX_IP_LOOKUPS:
            break
        ip = _resolve_global(h)
        if ip and ip not in by_ip:
            by_ip[ip] = h
    return [(ip, h, fetch_internetdb(ip)) for ip, h in by_ip.items()]


def _findings(
    domain: str, hosts: list[str], live: list[dict[str, Any]], note: str = ""
) -> list[FindingIn]:
    live_hosts = {r["host"] for r in live}
    extra = [h for h in hosts if h != domain]
    findings: list[FindingIn] = [
        FindingIn(
            check_id="surface.subdomains",
            category=Category.security,
            severity=Severity.info if (live_hosts or extra) else Severity.ok,
            title=(
                f"{len(live_hosts)} live host(s) found for {domain}"
                if live_hosts
                else f"{len(extra)} subdomain(s) found for {domain}"
                if extra
                else f"No extra subdomains found for {domain}"
            ),
            location=domain,
            summary=(
                "Subdomains found in certificate-transparency logs"
                + (" and checked for a live web server." if live else ".")
                + (f" {note}" if note else "")
            ),
            evidence={
                "subdomains": hosts[:100],
                "live": [
                    {k: r.get(k) for k in ("host", "url", "status", "webserver")} for r in live
                ][:100],
            },
        )
    ]
    # Live and non-production-looking: reachable right now — the strongest signal.
    for r in live:
        n = _nonprod_label(r["host"])
        if n:
            findings.append(
                FindingIn(
                    check_id="surface.nonprod",
                    category=Category.security,
                    severity=Severity.medium,
                    title=f"Non-production host is public: {r['host']}",
                    location=r["host"],
                    summary=(
                        f"This host looks like a {n} environment but is reachable from the "
                        "internet. Attackers look for these first."
                    ),
                    evidence={
                        "url": r.get("url"),
                        "status": r.get("status"),
                        "webserver": r.get("webserver"),
                    },
                    fix="Take it down, put it behind auth or a private network, or block indexing.",
                )
            )
    # Seen in certificate logs but not probed (no liveness tool) or not live: worth a look.
    for h in extra:
        if h in live_hosts:
            continue
        n = _nonprod_label(h)
        if n:
            findings.append(
                FindingIn(
                    check_id="surface.nonprod_seen",
                    category=Category.security,
                    severity=Severity.info,
                    title=f"Non-production subdomain exists: {h}",
                    location=h,
                    summary=(
                        f"A certificate was issued for this {n}-looking host, so it exists. "
                        "Check it isn't reachable from the internet."
                    ),
                    fix="If it's public, take it down or put it behind auth or a private network.",
                )
            )
    return findings


def your_addresses(db: Session) -> dict[str, str]:
    """Address to name of your servers (added in SecFlash, by address or as their last audit
    found them) and of the machines a cloud check read."""
    src = surface_sources(db)
    out = {a: str(m.get("name") or vendor) for a, (vendor, m) in src.machines.items()}
    for key, server in src.servers.items():
        try:
            ipaddress.ip_address(key)
        except ValueError:
            continue  # a host name: its audit's address is listed too
        out[key] = server.name
    return out


def run_attack_surface(ctx: JobContext) -> None:
    app = ctx.app
    app_url, app_host = site_of(app)
    try:
        check_url_resolved(app_url + "/", app.allowed_ports)
    except TargetBlocked as exc:
        raise JobSkipped(f"blocked by the SSRF guard: {exc}") from exc
    domain = _root_domain(app_host)

    # Discover: crt.sh always (free), plus subfinder if the CLI is installed. certs is None when
    # crt.sh didn't answer.
    certs = fetch_certs(domain)
    found = {s.host for s in certs or []}
    sub = shutil.which("subfinder")
    if sub:
        proc = subprocess.run(  # noqa: S603
            [sub, "-silent", "-d", domain],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=TIMEOUT,
            check=False,
        )
        found.update(parse_subfinder(proc.stdout))
    found.add(app_host.lower())
    hosts = sorted(found)[:MAX_HOSTS]
    # The domain's list of names, and one alert for the ones that weren't on it.
    note_names(ctx.db, app, domain, certs, found)

    # Liveness: only when the ProjectDiscovery httpx CLI is present. We gate it on subfinder because
    # the two Go tools are installed together, and the name "httpx" otherwise collides with the
    # Python httpx library's CLI (/opt/venv/bin/httpx), which takes completely different arguments.
    live: list[dict[str, Any]] = []
    http = shutil.which("httpx") if sub else None
    probe = probe_targets(hosts, list(app.allowed_ports or [])) if http else []
    if http and probe:
        probed = subprocess.run(  # noqa: S603
            [http, "-json", "-silent", "-no-color"],
            input="\n".join(probe),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=TIMEOUT,
            check=False,
        )
        live = parse_httpx(probed.stdout)

    # Open ports + known CVEs per public IP, from Shodan's free InternetDB (no key). Where that
    # may not be asked, our own look at the app's own address: ports only, no known holes.
    shodan = cloud_mode.internetdb_allowed()
    if shodan:
        looks = _shodan_looks(app_host.lower(), hosts, live)
    else:
        looks = [(ip, app_host.lower(), d) for ip, d in own_look(app_host, OWN_LOOK_PORTS)]
    seen_by = "Shodan" if shodan else "SecFlash"
    ip_findings: list[FindingIn] = []
    for ip, h, data in looks:
        ip_findings += _ip_findings(ip, h, data, seen_by)

    # CNAME chains that end in a name that doesn't exist, app host first (DNS lookups only).
    dangling = check_hosts([app_host.lower(), *hosts])
    # Service-specific takeover templates on the subdomains (Nuclei, through the guard).
    takeover = check_takeover(
        hosts, app_host, live, list(app.allowed_ports or []), dangling.checked
    )

    names = surface_names.build(hosts, dangling, live, bool(http))
    # A name that shows a server's real address while the app sits behind a CDN (DNS only).
    origin = origin_findings(app_host, names, your_addresses(ctx.db))

    meta = {
        "domain": domain,
        "subdomains": hosts,
        "live": len(live),
        "probed": bool(http),
        "ips": len(looks),
        # A look that failed has no ports list: not read, never "nothing open".
        "looks": [
            {"ip": ip, "host": h, "ports": d.get("ports"), "cves": len(d.get("vulns") or [])}
            for ip, h, d in looks
        ],
        "names": names,
        "ports_seen_by": seen_by.lower(),
        "known_holes_checked": shodan,
        "dns": dangling.meta(),
        "takeover": takeover.meta(),
    }
    note = "" if shodan else HOLES_NOT_CHECKED
    findings = _findings(domain, hosts, live, note) + ip_findings + dangling.findings
    findings += takeover.findings + origin
    # A host whose lookup failed (SERVFAIL, timeout) keeps its older dangling finding open, and
    # one the takeover run didn't vouch for keeps its takeover finding open.
    dns_open, takeover_open = dangling.keep_open(), takeover.keep_open()
    save(ctx, SOURCE, findings, meta, keep_open=lambda f: dns_open(f) or takeover_open(f))
