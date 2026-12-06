"""Merges re_static's per-script findings into one finding per check per app. A Next.js build
splits the app into many chunks that each name /admin, and chunk names change on every deploy,
so per-file findings were both repeated and reopened as new. The merged finding sits at the app's
URL (a stable fingerprint) and lists the files in evidence.
Uses: core.findings. Used by: worker.jobs.re_exposure.static.
"""

from collections.abc import Callable
from typing import Any

from core.findings import SEVERITY_RANK, FindingIn

MAX_FILES = 20
# Evidence lists joined across files, with their caps.
_LISTS = {"routes": 30, "hosts": 10, "matches": 5, "tools": 20, "writes": 20, "examples": 3}
_COUNTS = ("comments", "console", "bytes")


def _routes_title(ev: dict[str, Any]) -> str:
    return f"Private-looking routes named in JS: {', '.join(ev['routes'][:3])}"


def _hosts_title(ev: dict[str, Any]) -> str:
    return f"Internal or staging addresses in JS: {', '.join(ev['hosts'][:3])}"


def _webmcp_title(ev: dict[str, Any]) -> str:
    writes = ev.get("writes") or []
    return "The page declares tools for AI agents (WebMCP)" + (
        f" that change data: {', '.join(writes[:3])}" if writes else ""
    )


_TITLES: dict[str, Callable[[dict[str, Any]], str]] = {
    "re.hidden_routes": _routes_title,
    "re.internal_urls": _hosts_title,
    "re.webmcp_declared": _webmcp_title,
}
# The checks analyse_script and map_finding report once per script.
PER_FILE_CHECKS = (
    "re.source_map_public",
    "re.bundle_readable",
    "re.comments_left",
    "re.internal_urls",
    "re.hidden_routes",
    "re.dev_build",
    "re.client_side_signing",
    "re.webmcp_declared",
)


def _merge(parts: list[FindingIn], location: str) -> FindingIn:
    # The worst part leads: its severity, wording and per-file details (readability, map info).
    base = max(parts, key=lambda f: SEVERITY_RANK.get(f.severity, 0))
    files = sorted({str(p.evidence.get("file") or p.location) for p in parts})
    ev = {k: v for k, v in base.evidence.items() if k != "file"}
    for key, cap in _LISTS.items():
        if any(key in p.evidence for p in parts):
            seen: dict[str, None] = {}
            for p in parts:
                for item in p.evidence.get(key) or []:
                    seen.setdefault(item, None)
            items = sorted(seen) if key != "examples" else list(seen)
            ev[key] = items[:cap]
            if key == "routes":
                ev["route_count"] = len(items)
    for key in _COUNTS:
        if any(key in p.evidence for p in parts):
            ev[key] = sum(int(p.evidence.get(key) or 0) for p in parts)
    if base.check_id == "re.source_map_public":
        ev["maps"] = [
            {k: p.evidence.get(k) for k in ("file", "map", "own_sources", "has_content")}
            for p in sorted(parts, key=lambda p: str(p.evidence.get("file")))
        ][:MAX_FILES]
    ev["files"] = files[:MAX_FILES]
    ev["file_count"] = len(files)
    title = _TITLES[base.check_id](ev) if base.check_id in _TITLES else base.title
    summary = base.summary
    if len(files) > 1:
        summary += f" Seen in {len(files)} files."
    return base.model_copy(
        update={"title": title, "location": location, "summary": summary, "evidence": ev}
    )


def per_app(findings: list[FindingIn], location: str) -> list[FindingIn]:
    """One finding per per-file check, at `location` (the app's URL); everything else as is."""
    groups: dict[str, list[FindingIn]] = {}
    out: list[FindingIn] = []
    for f in findings:
        if f.check_id in PER_FILE_CHECKS:
            groups.setdefault(f.check_id, []).append(f)
        else:
            out.append(f)
    return [_merge(parts, location) for parts in groups.values()] + out
