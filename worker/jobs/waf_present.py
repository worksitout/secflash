"""Is a web firewall (WAF) in front of the app? Runs wafw00f against the app URL, and fetches the
home page once to read the edge's own headers: wafw00f knows Vercel only by its challenge page, so
a Vercel (or Cloudflare, Sucuri, Imperva, DataDome) site is recognised by its headers, or by a
firewall block it answers with (core.host_block). Reports the WAF found, or that there is none.

The URL goes through the SSRF guard first, wafw00f's own requests go through
the guarded proxy with redirects off, and the home page fetch uses the guarded client.
Uses: wafw00f (subprocess), core.host_block, core.findings, core.targets, worker.jobs.guard_proxy,
worker.jobs.host_blocks, worker.jobs.save. Used by: worker.jobs.
"""

import json
import shutil
import subprocess

import httpx

from core.findings import Category, FindingIn, Severity
from core.host_block import GENERIC, detect_block, edge_firewall
from core.targets import TargetBlocked, check_url_resolved, get_capped, guarded_client
from worker.jobs.base import JobContext, JobSkipped, site_of
from worker.jobs.guard_proxy import GuardProxy, HostGuard
from worker.jobs.host_blocks import note_block
from worker.jobs.save import save

SOURCE = "waf_present"
_GENERIC = {"", "none", "generic"}
# The firewall a vendor's block comes from, for the title.
_BLOCK_FIREWALL = {
    "Vercel": "Vercel Firewall",
    "Cloudflare": "Cloudflare",
    "AWS WAF": "AWS WAF",
    "Akamai": "Akamai",
    "Imperva": "Imperva Cloud WAF",
    "Sucuri": "Sucuri Website Firewall",
    "DataDome": "DataDome bot protection",
    "Fastly": "Fastly Next-Gen WAF",
    "Netlify": "Netlify rate limiting",
}


def _present(url: str, firewall: str, maker: str, summary: str, evidence: dict) -> FindingIn:
    named = firewall.lower() not in _GENERIC
    label = (
        f"{firewall} ({maker})"
        if named and maker and maker.lower() != firewall.lower()
        else firewall
    )
    return FindingIn(
        check_id="waf.present",
        category=Category.security,
        severity=Severity.ok,
        title=f"Web firewall in front: {label}" if named else "A web firewall is in front",
        location=url,
        summary=summary,
        evidence=evidence,
    )


def parse_wafw00f(output: str) -> list[FindingIn]:
    """Turn wafw00f JSON (a list of result rows) into one finding: the WAF it named, or a medium
    'no WAF' finding. Bad or empty output raises ValueError: a tool that didn't answer proves
    nothing, so it must not report (or close) 'no WAF'."""
    data = json.loads(output or "")
    rows = data if isinstance(data, list) else [data]
    if not rows or not isinstance(rows[0], dict):
        raise ValueError("wafw00f returned no result")
    row = rows[0]
    url = str(row.get("url") or "")
    name = str(row.get("firewall") or "").strip()
    if row.get("detected"):
        maker = str(row.get("manufacturer") or "").strip()
        return [
            _present(
                url,
                name,
                maker,
                "wafw00f detected a web application firewall in front of the site.",
                {"firewall": name, "manufacturer": str(row.get("manufacturer") or "")},
            )
        ]
    return [
        FindingIn(
            check_id="waf.none",
            category=Category.security,
            severity=Severity.medium,
            title="No web firewall in front of the site",
            location=url,
            summary=(
                "wafw00f found no web application firewall in front of the site, and its headers "
                "name no platform with a built-in firewall. A WAF blocks common attacks (SQL "
                "injection, XSS, scanners) before they reach the app."
            ),
            fix="Put a WAF in front: Coraza + the OWASP Core Rule Set in Caddy, or Cloudflare.",
        )
    ]


def from_headers(url: str, status: int, headers: httpx.Headers, body: bytes) -> FindingIn | None:
    """waf.present from one home page answer: a firewall block from a named vendor, or the
    headers of a platform that always has a firewall in front. None when neither shows."""
    block = detect_block(status, headers, body)
    if block is not None and block.vendor != GENERIC:
        firewall = _BLOCK_FIREWALL.get(block.vendor, block.vendor)
        return _present(
            url,
            firewall,
            block.vendor,
            f"The site answered SecFlash with {block.vendor}'s firewall ({block.evidence}), so a "
            "web firewall is in front of it.",
            {"firewall": firewall, "manufacturer": block.vendor, "seen_by": block.evidence},
        )
    edge = edge_firewall(headers)
    if edge is None:
        return None
    vendor, firewall, seen = edge
    return _present(
        url,
        firewall,
        vendor,
        f"The site is served through {vendor} ({seen}), whose edge puts {firewall} in front of "
        "every site on it.",
        {"firewall": firewall, "manufacturer": vendor, "seen_by": seen},
    )


def run_waf_present(ctx: JobContext) -> None:
    app = ctx.app
    app_url, _ = site_of(app)
    url = app_url.rstrip("/") + "/"
    try:
        check_url_resolved(url, app.allowed_ports)
    except TargetBlocked as exc:
        raise JobSkipped(f"blocked by the SSRF guard: {exc}") from exc
    tool = shutil.which("wafw00f")
    if tool is None:
        raise JobSkipped("wafw00f is not installed in the worker")
    ports = list(app.allowed_ports or [])
    with GuardProxy(HostGuard(ports).allows, ports) as proxy:
        proc = subprocess.run(  # noqa: S603
            [tool, "-r", "-p", proxy.server, "-f", "json", "-o", "-", url],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    seen: FindingIn | None = None
    try:
        with guarded_client(ports, timeout=15) as client:
            r, body = get_capped(client, url, 64_000)
        block = detect_block(r.status_code, r.headers, body)
        if block is not None:
            note_block(ctx, block, SOURCE)
        seen = from_headers(url, r.status_code, r.headers, body)
    except TargetBlocked as exc:
        raise JobSkipped(f"blocked by the SSRF guard: {exc}") from exc
    except httpx.HTTPError:
        seen = None  # wafw00f's answer stands alone
    try:
        findings = parse_wafw00f(proc.stdout)
    except ValueError as exc:
        if seen is None:
            raise RuntimeError(
                f"wafw00f gave no result (exit {proc.returncode}): {proc.stderr.strip()[-200:]}"
            ) from exc
        findings = [seen]
    if findings[0].check_id == "waf.none" and seen is not None:
        findings = [seen]  # wafw00f missed it; the platform's headers show it
    found = findings[0]
    save(
        ctx,
        SOURCE,
        findings,
        {
            "detected": found.check_id == "waf.present",
            "title": found.title,
            **({"evidence": found.evidence} if found.evidence else {}),
        },
    )
