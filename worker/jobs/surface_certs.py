"""Certificate logs for one domain, as crt.sh's JSON gives them: one entry per name under the domain
with its newest certificate (when it was logged, who issued it) and whether a wildcard
certificate names it. None when crt.sh didn't answer, which is never the same as "no names".
crt.sh is a data source, not the scan target: nothing is sent to the names themselves.
Uses: httpx, app.services.domain_names (Seen).
Used by: worker.jobs (attack_surface, new_names).
"""

import json
import re
from datetime import UTC, datetime

import httpx

from app.services.domain_names import CERTIFICATE, Seen

CRTSH_URL = "https://crt.sh/"
# A domain with more names than this is cut; the rest wait for a later look.
MAX_NAMES = 5000
_ORG = re.compile(r'(?:^|,\s*)O=(?:"([^"]*)"|([^,]+))')


def issuer_org(issuer_name: str) -> str:
    """The organisation of a certificate issuer ("C=US, O=Let's Encrypt, CN=R11" gives "Let's
    Encrypt"), else the whole name."""
    found = _ORG.search(issuer_name or "")
    if not found:
        return (issuer_name or "").strip()[:200]
    return (found.group(1) or found.group(2) or "").strip()[:200]


def _when(raw: object) -> datetime | None:
    try:
        at = datetime.fromisoformat(str(raw))
    except (TypeError, ValueError):
        return None
    return at if at.tzinfo else at.replace(tzinfo=UTC)


def parse_certs(body: str, domain: str) -> list[Seen] | None:
    """One Seen per name under `domain` (the domain itself included), newest certificate first
    kept. A wildcard name (*.dev.shop.example) counts as dev.shop.example, marked wildcard.
    None when the body isn't crt.sh's list."""
    try:
        rows = json.loads(body or "")
    except (ValueError, TypeError):
        return None
    if not isinstance(rows, list):
        return None
    suffix = "." + domain
    out: dict[str, Seen] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        logged = _when(row.get("entry_timestamp")) or _when(row.get("not_before"))
        issuer = issuer_org(str(row.get("issuer_name") or ""))
        names = str(row.get("name_value", "")).split("\n") + [str(row.get("common_name", ""))]
        for raw in names:
            name = raw.strip().lower().rstrip(".")
            wildcard = name.startswith("*.")
            host = name.removeprefix("*.")
            if not host or not (host == domain or host.endswith(suffix)) or "*" in host:
                continue
            was = out.get(host)
            if was is None:
                if len(out) >= MAX_NAMES:
                    continue
                out[host] = Seen(host, CERTIFICATE, logged, issuer, wildcard)
                continue
            newer = logged is not None and (
                was.cert_logged_at is None or logged > was.cert_logged_at
            )
            out[host] = Seen(
                host,
                CERTIFICATE,
                logged if newer else was.cert_logged_at,
                issuer if newer else was.cert_issuer,
                was.wildcard or wildcard,
            )
    return list(out.values())


def fetch_certs(domain: str) -> list[Seen] | None:
    """Every name ever certified under the domain, from crt.sh (free, no key). None when crt.sh
    didn't answer or answered with something else (it often times out on big domains)."""
    try:
        resp = httpx.get(
            CRTSH_URL,
            params={"q": f"%.{domain}", "output": "json"},
            timeout=30,
            headers={"User-Agent": "SecFlash"},
            follow_redirects=True,
        )
        resp.raise_for_status()
    except httpx.HTTPError:
        return None
    return parse_certs(resp.text, domain)
