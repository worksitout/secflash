"""Suspicious files and links: matches every URL a page references (links, sources, form actions,
<head> tags, URLs in comments) against the research url patterns (backups, dumps, .env variants,
logs, keys, HAR/Postman exports, signed storage links, dev tunnels, admin and ops tools, debug
endpoints). A same-site match is confirmed with one GET of its first bytes through the SSRF guard
(rule 14), in the re_static job (rule 6); a third-party one is never fetched. A Firebase database
link is reported, never tested: that request would go to Google, not the scanned site.
Only host and path are kept, never a query string (signed links carry their credential there).
Uses: .leaks (patterns), core.targets, worker.jobs.entities. Used by: .dom, .static.
"""

import re
from typing import Any
from urllib.parse import unquote, urljoin, urlsplit

import httpx

from core.findings import Category, FindingIn, Severity
from core.targets import TargetBlocked, get_capped
from worker.jobs.entities import is_third_party
from worker.jobs.re_exposure import leaks

MAX_URLS = 400  # per page
MAX_HITS = 30  # per page
MAX_CONFIRM = 25  # GETs per scan
_IMAGE = re.compile(r"\.(?:png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf)$", re.I)
_URL_IN_TEXT = re.compile(r"""(?:https?://|(?<![\w.~/-])/)[^\s"'<>()]{2,300}""")
# Patterns that judge the host: the app's own host doesn't count (a staging app or one on a dev
# port would otherwise match every link it has).
HOST_MATCH = {"host", "netloc"}
# Already reported by re_static's own source-map check.
COVERED = {"url.source_map"}
SEVERITY = {"high": Severity.critical, "medium": Severity.medium, "suspicious": Severity.info}
# A folder word ("testing", "archive", "private") right after one of these is the name of a
# category or tag page (/category/testing/, /tags/private/), not a copy of the site.
_TAXONOMY = {"category", "categories", "tag", "tags", "topic", "topics", "label", "labels"}
_TAXONOMY_PATTERNS = {"url.staging_path"}


def _taxonomy_name(path: str, rx: re.Pattern[str]) -> bool:
    """Every folder the staging pattern matches in this path sits right after a taxonomy word."""
    segments = [s for s in path.split("/") if s]
    hits = [i for i, s in enumerate(segments) if rx.search("/" + s + "/")]
    return bool(hits) and all(i > 0 and segments[i - 1] in _TAXONOMY for i in hits)


def urls_in_text(text: str) -> list[str]:
    return _URL_IN_TEXT.findall(text)[:50]


def _parts(url: str) -> dict[str, str]:
    p = urlsplit(url)
    host = (p.hostname or "").lower()
    path = unquote(p.path).lower()
    return {
        "path": path,
        "path_query": path + ("?" + p.query.lower() if p.query else ""),
        "query": p.query,
        "host": host,
        "host_path": host + p.path,
        "netloc": p.netloc.lower(),
        "full": url,
    }


def match(raw_urls: list[str], page_url: str, app_host: str) -> list[dict[str, Any]]:
    """Pattern hits for the URLs one page references. Each: pattern id, tier, the URL without
    its query, whether it's on the app's own site, and whether one GET may confirm it."""
    out: dict[tuple[str, str], dict[str, Any]] = {}
    pats = [p for p in leaks.patterns("url") if p.id not in COVERED]
    for raw in dict.fromkeys(raw_urls[:MAX_URLS]):
        url = raw if raw.startswith(("file:", "\\\\")) else urljoin(page_url, raw.strip())
        p = urlsplit(url)
        if p.scheme not in ("http", "https", "file", "") or len(url) > 2000:
            continue
        parts, low = _parts(url), url.lower()
        same = p.scheme in ("http", "https") and not is_third_party(parts["host"], app_host)
        for pat in pats:
            if pat.keywords and not any(k in low for k in pat.keywords):
                continue
            if not pat.regex.search(parts.get(pat.match_on, parts["path"])):
                continue
            if pat.match_on == "path" and parts["path"] in ("", "/"):
                continue
            if pat.match_on in HOST_MATCH and parts["host"] == app_host.lower():
                continue
            if pat.id in _TAXONOMY_PATTERNS and _taxonomy_name(parts["path"], pat.regex):
                continue
            bare = f"{p.scheme}://{p.netloc}{p.path}"[:300] if p.netloc else url.split("?")[0][:300]
            tier = pat.tier
            if pat.id.startswith("url.presigned") and _IMAGE.search(p.path):
                tier = "medium"  # a signed image link is usually a user's own upload
            key = (pat.id, bare)
            if key not in out and len(out) < MAX_HITS:
                out[key] = {
                    "id": pat.id,
                    "tier": tier,
                    "url": bare,
                    "same_site": same,
                    "confirm": bool(same and pat.confirm is not None),
                }
    return list(out.values())


def confirm(client: httpx.Client, hits: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One GET of the first bytes for each same-site hit that has a confirmation. Sets
    "confirmed" (True/False) and the status; keeps no body. Hits beyond the cap stay unchecked."""
    by_id = {p.id: p for p in leaks.patterns("url")}
    tried = 0
    for h in hits:
        spec = by_id[h["id"]].confirm if h["id"] in by_id else None
        if not h.get("confirm") or spec is None or tried >= MAX_CONFIRM:
            continue
        tried += 1
        size = int(spec.get("bytes", 0)) or 512
        try:
            r, body = get_capped(client, h["url"], size, headers={"Range": f"bytes=0-{size - 1}"})
        except (httpx.HTTPError, TargetBlocked):
            continue
        h["status"] = r.status_code
        html = "html" in r.headers.get("content-type", "") or body.lstrip()[:1] == b"<"
        ok = r.status_code in (200, 206) and bool(body.strip())
        if spec.get("signature"):
            sig = re.compile(spec["signature"], re.M)
            ok = ok and bool(sig.search(body.decode("latin-1")))
        if spec.get("not_html"):
            ok = ok and not html
        h["confirmed"] = ok
    return hits


def _labels(hits: list[dict[str, Any]]) -> str:
    names = [h["url"].rstrip("/").rsplit("/", 1)[-1] or h["url"] for h in hits]
    return ", ".join(list(dict.fromkeys(names))[:3])


def findings(page_url: str, hits: list[dict[str, Any]]) -> list[FindingIn]:
    """Exposed files (confirmed, or links that are the leak themselves), suspected ones, and
    Firebase databases to check."""
    firebase = [h for h in hits if h["id"] == "url.firebase_rtdb"]
    rest = [h for h in hits if h["id"] != "url.firebase_rtdb" and h.get("confirmed") is not False]
    exposed = [
        h for h in rest if h["tier"] != "suspicious" and (h.get("confirmed") or not h["confirm"])
    ]
    suspected = [h for h in rest if h not in exposed]
    out: list[FindingIn] = []
    if exposed:
        tier = leaks.worst([h["tier"] for h in exposed])
        out.append(
            FindingIn(
                check_id="re.exposed_files",
                category=Category.re,
                severity=SEVERITY[tier],
                title=f"Files or links that shouldn't be public: {_labels(exposed)}",
                location=page_url,
                summary="The page points at files that hand over code, data or settings "
                "(backups, dumps, .env files, logs, keys), or at links that are a leak "
                "themselves (signed storage links, developer tunnels). Same-site files were "
                "confirmed with one request; only their first bytes were read and not kept.",
                evidence={"page": page_url, "files": exposed},
            )
        )
    if suspected:
        out.append(
            FindingIn(
                check_id="re.suspicious_links",
                category=Category.re,
                severity=Severity.info,
                title=f"Links we suspect lead somewhere private: {_labels(suspected)}",
                location=page_url,
                summary="These links may lead to admin tools, staging copies, API "
                "specs or shared documents. Nothing was proven: open each one logged out and "
                "check what it shows.",
                evidence={"page": page_url, "links": suspected},
            )
        )
    if firebase:
        dbs = sorted({urlsplit(h["url"]).hostname or "" for h in firebase})
        out.append(
            FindingIn(
                check_id="re.firebase_database",
                category=Category.re,
                severity=Severity.info,
                title=f"Firebase database to check: {', '.join(dbs[:3])}",
                location=page_url,
                summary="The page names your Firebase Realtime Database. We didn't test whether "
                "anyone can read it, because that request would go to Google's servers, not "
                "your site. Open https://<database>/.json?shallow=true in a private window: "
                '"Permission denied" is what you want to see.',
                evidence={"page": page_url, "databases": dbs},
            )
        )
    return out
