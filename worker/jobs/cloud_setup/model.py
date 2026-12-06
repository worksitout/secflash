"""Shapes shared by the setup file readers: a place in a file, and the finding built from the
places of one kind in one file (lines in the evidence, so the issue keeps its identity when lines
move). A place never holds a key's value, only where it sits.
Uses: core.codes, core.findings. Used by: worker.jobs.cloud_setup.*.
"""

from dataclasses import dataclass
from urllib.parse import quote

from core.codes import resolve
from core.findings import Category, FindingIn, Severity

MAX_LINES = 20
MAX_LISTED = 20


@dataclass
class Place:
    line: int  # 1-based; 0 when it has no line (something missing from the file)
    what: str  # "service db: 5432"; never a key's value


def finding(
    check_id: str,
    file: str,
    places: list[Place],
    repo: str,
    sha: str,
    severity: Severity,
    summary: str,
) -> FindingIn:
    """One issue per kind per file. `summary` may hold {what}: the places, joined."""
    code = resolve(check_id, "code")
    lines = sorted({p.line for p in places if p.line})
    first = lines[0] if lines else 0
    what = list(dict.fromkeys(p.what for p in places if p.what))
    blob = f"https://github.com/{repo}/blob/{sha}/{quote(file)}"
    return FindingIn(
        check_id=check_id,
        category=Category.code,
        severity=severity,
        title=f"{code.name}: {file}" + (f" ({len(what)} places)" if len(what) > 1 else ""),
        location=f"{repo}/{file}#{check_id.rsplit('.', 1)[-1]}",
        summary=summary.format(what="; ".join(what[:MAX_LISTED])),
        evidence={
            "file": file,
            "line": first or None,
            "lines": lines[:MAX_LINES],
            "places": len(what) or len(places),
            "found": what[:MAX_LISTED],
            "commit": sha[:12],
            "link": f"{blob}#L{first}" if first else blob,
        },
        fix=" ".join(code.preset.steps) if code.preset else "",
    )
