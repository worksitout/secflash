"""Known holes in the packages of a folder that has a package.json and no lockfile (code_lockfiles
.missing). OSV-Scanner reads lockfiles only, so for each such folder a lockfile is written in the
scan's work folder (never in the repo) with the version each package's range names: a pinned
version as it is, a range (^1.2.3, ~1.2.3, >=1.2.3) by its lowest version. OSV-Scanner reads
those; the findings name the folder's package.json and say the version was resolved from the
range (evidence "resolved_from"). A hole found by a range's lowest version is rated info: the
version an install picks may be newer and fixed. Tags, git and file references are skipped.
Uses: json, re, core.findings, worker.jobs.code_deps, worker.jobs.code_lockfiles.
Used by: worker.jobs.code_scan.
"""

import json
import re
import subprocess  # noqa: S404 (only for its TimeoutExpired)
from collections.abc import Callable
from pathlib import Path
from typing import Any

from core.findings import SEVERITY_RANK, FindingIn, Severity
from worker.jobs import code_deps, code_lockfiles
from worker.jobs.security.exploit_data import ExploitData

PINNED, RANGE = "pinned", "range"
_VERSION = r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?"
_PIN = re.compile(rf"\s*(?:=|v)?\s*({_VERSION})\s*")
_LOWEST = re.compile(rf"\s*(?:\^|~|>=)\s*v?({_VERSION})\s*(?:<\s*v?{_VERSION}\s*)?")
LOCK = "package-lock.json"
RANGE_NOTE = (
    " The repo has no lockfile here, so the version was taken from the range in package.json: "
    "its lowest version. An install may pick a newer one in which the hole is fixed; add a "
    "lockfile to know."
)
PINNED_NOTE = (
    " The repo has no lockfile here; package.json pins this version, so an install gets it."
)


def resolve(wanted: str) -> tuple[str, str] | None:
    """(version, PINNED or RANGE) for what package.json asks: 1.4.2 is pinned; ^1.4.2, ~1.4.2 and
    >=1.4.2 are a range read by its lowest version. None for anything else (a tag, *, x ranges,
    alternatives, a git, file or URL reference)."""
    if m := _PIN.fullmatch(wanted):
        return m.group(1), PINNED
    if m := _LOWEST.fullmatch(wanted):
        return m.group(1), RANGE
    return None


def _own_name(folder: Path) -> str:
    try:
        doc = json.loads((folder / "package.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    return str(doc.get("name") or "") if isinstance(doc, dict) else ""


def write_locks(
    repo_dir: Path, folders: list[str], dest: Path
) -> dict[str, dict[str, tuple[str, str, str]]]:
    """A lockfile per folder under dest, at the folder's own path, with the packages whose
    version could be resolved. Returns {folder: {package: (version, how, range as written)}}."""
    out: dict[str, dict[str, tuple[str, str, str]]] = {}
    for rel in folders[: code_lockfiles.MAX_LISTED]:
        src = repo_dir if rel == "." else repo_dir / rel
        packages: dict[str, Any] = {}
        resolved: dict[str, tuple[str, str, str]] = {}
        for pkg in code_lockfiles.declared(src):
            got = resolve(pkg["wanted"])
            if got is None:
                continue
            resolved[pkg["name"]] = (got[0], got[1], pkg["wanted"])
            entry: dict[str, Any] = {"version": got[0]}
            if pkg["dev"]:
                entry["dev"] = True
            packages[f"node_modules/{pkg['name']}"] = entry
        if not packages:
            continue
        root = {"name": _own_name(src) or "unlocked", "version": "0.0.0"}
        doc = {"name": root["name"], "lockfileVersion": 3, "packages": {"": root, **packages}}
        folder = dest if rel == "." else dest / rel
        folder.mkdir(parents=True, exist_ok=True)
        (folder / LOCK).write_text(json.dumps(doc), encoding="utf-8")
        out[rel] = resolved
    return out


def scan(
    repo: str,
    repo_dir: Path,
    folders: list[str],
    work: Path,
    run: Callable[[list[str]], str | None],
    intel: ExploitData | None = None,
) -> tuple[list[FindingIn], str]:
    """The findings for the folders without a lockfile, and a line for the scanners list ("" when
    nothing could be resolved). run is the code scan's way to run OSV-Scanner on a folder."""
    dest = work / "unlocked"
    resolved = write_locks(repo_dir, folders, dest)
    if not resolved:
        return [], ""
    count = sum(len(v) for v in resolved.values())
    try:
        raw = run(["osv-scanner", "scan", "source", "-r", "--format", "json", str(dest)])
        report = json.loads(raw) if raw and raw.strip() else {}
        found = findings(report, repo, dest, resolved, intel)
    except (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired) as exc:
        return [], f"package.json ranges: failed: {str(exc)[:200]}"
    return found, f"{count} packages read from package.json ranges (no lockfile)"


def _folder_of(lockfile: str) -> str:
    parent = lockfile.rsplit("/", 1)[0] if "/" in lockfile else "."
    return parent


def findings(
    report: dict[str, Any],
    repo: str,
    dest: Path,
    resolved: dict[str, dict[str, tuple[str, str, str]]],
    intel: ExploitData | None = None,
    left_out: dict[str, int] | None = None,
) -> list[FindingIn]:
    """OSV-Scanner's findings for the written lockfiles, named by the folder's package.json and
    marked with how each version was resolved; a range's lowest version is rated info."""
    out: list[FindingIn] = []
    for f in code_deps.osv_findings(report, repo, str(dest), intel, left_out):
        ev = dict(f.evidence or {})
        lockfile = str(ev.get("lockfile") or "")
        folder = _folder_of(lockfile)
        manifest = "package.json" if folder == "." else f"{folder}/package.json"
        got = resolved.get(folder, {}).get(str(ev.get("package") or ""))
        if got is None:
            continue
        _, how, wanted = got
        ev |= {"lockfile": manifest, "resolved_from": how, "range": wanted}
        severity, summary = f.severity, (f.summary or "")
        if how == RANGE:
            severity = min(severity, Severity.info, key=SEVERITY_RANK.__getitem__)
            summary += RANGE_NOTE
        else:
            summary += PINNED_NOTE
        location = f.location.replace(f"/{lockfile}#", f"/{manifest}#", 1)
        update = {"evidence": ev, "severity": severity, "summary": summary, "location": location}
        out.append(f.model_copy(update=update))
    return out
