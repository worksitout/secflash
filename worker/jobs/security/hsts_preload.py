"""HSTS preload, part of the headers check: whether the app's domain is on the HTTPS-only list
built into browsers (Chromium's preload list, which Firefox and Safari also use). On it, even a
first visit can't be pushed onto plain http. One finding (SF-SEC-118) for an https app that sends
HSTS but whose name the list doesn't cover; a site with no HSTS at all already has SF-SEC-101.

The list ships in the worker image, reduced to names (infra/hsts-preload/reduce.py) at the
Chromium commit pinned in infra/docker/worker.Dockerfile, and is read line by line here: nothing
is asked of any service. No list (a dev laptop) means not checked, and the old issue stays open.
Uses: core.findings, worker.jobs.attack_surface (registrable domain). Used by:
worker.jobs.security.headers.
"""

import ipaddress
import os
from pathlib import Path

from core.findings import Category, FindingIn, Severity
from worker.jobs.attack_surface import _root_domain

CHECK_ID = "headers.hsts_preload"
LIST_PATH = "/opt/secflash-hsts/preload.txt"
SUBMIT = "https://hstspreload.org/"
PRELOAD_HSTS = "max-age=63072000; includeSubDomains; preload"


def list_path() -> Path | None:
    for cand in (os.environ.get("SECFLASH_HSTS_PRELOAD", ""), LIST_PATH):
        if cand and Path(cand).is_file():
            return Path(cand)
    return None


def _names(host: str) -> set[str]:
    """The host and every parent name above it, down to the top-level domain."""
    labels = host.lower().rstrip(".").split(".")
    return {".".join(labels[i:]) for i in range(len(labels))}


def covering(host: str, path: Path) -> str | None:
    """The list entry that makes the host HTTPS-only: the name itself, or a parent listed with
    its subdomains. None when nothing covers it."""
    wanted = _names(host)
    own = host.lower().rstrip(".")
    with path.open(encoding="utf-8") as f:
        for line in f:
            name, _, subs = line.rstrip("\n").partition("\t")
            if name in wanted and (name == own or subs == "1"):
                return name
    return None


def checkable(host: str) -> bool:
    """A real domain name: not an IP address, not a bare machine name."""
    try:
        ipaddress.ip_address(host.strip("[]"))
        return False
    except ValueError:
        return "." in host


def finding(host: str, hsts: str, path: Path) -> FindingIn | None:
    """SF-SEC-118 when the host sends HSTS but the list doesn't cover it; None otherwise."""
    if not hsts or not checkable(host) or covering(host, path) is not None:
        return None
    root = _root_domain(host)
    asks = "preload" in hsts.lower()
    summary = (
        "The HSTS header asks to be put on the browsers' HTTPS-only list, but the name is not "
        "on it yet. Until it is, a visitor's very first visit can still be pushed onto plain http."
        if asks
        else "Browsers learn the HTTPS-only rule from the HSTS header only after a first visit. "
        "Names on the list built into browsers are safe from the very first visit."
    )
    return FindingIn(
        check_id="headers.hsts_preload",
        category=Category.security,
        severity=Severity.info,
        title="Domain is not on the browsers' HTTPS-only list",
        location=host,
        summary=summary,
        evidence={"host": host, "domain": root, "hsts": hsts[:300], "asks_preload": asks},
        fix=(
            f"Check every subdomain of {root} works over https, send Strict-Transport-Security: "
            f"{PRELOAD_HSTS} on {root}, then submit {root} at {SUBMIT}."
        ),
    )
