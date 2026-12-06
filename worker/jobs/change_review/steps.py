"""What one change added, found with the code scan's own runners and parsers on a clone checked
out at the pull request's head: secrets in the new commits (Betterleaks or gitleaks on base..head,
worker.jobs.secret_tool; a review never asks a key's service whether the key works), risky code on
the lines the change added or changed (worker.jobs.code_patterns, changed files only), the package
diff from the base's and the head's SBOM, and known holes and malicious packages among the new or
changed packages (OSV-Scanner, with KEV, EPSS and "dev only"). Nothing from the repo is run. The
ignore file is read from the base, so a pull request can't hide its own files from the review.

Uses: worker.jobs (code_scan, code_deps, code_patterns, secret_tool, threats.inventory), core
(codes, findings, repo_scope), .diff, .packages. Used by: worker.jobs.change_review.run.
"""

import subprocess  # noqa: S404 (only for its TimeoutExpired)
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.models import App
from core.codes import resolve
from core.config import get_settings
from core.findings import SEVERITY_RANK, FindingIn, Severity
from core.repo_scope import parse_repo_patterns, path_in_scope, read_ignore_file
from worker.jobs import code_deps, code_dev_only, code_patterns, code_scan, secret_tool
from worker.jobs.change_review.diff import MAX_FILES, Change
from worker.jobs.change_review.packages import PackageDiff
from worker.jobs.change_review.packages import diff as package_diff
from worker.jobs.code_deps_rows import versions_of
from worker.jobs.security.exploit_data import ExploitData
from worker.jobs.threats import inventory

MAX_ITEMS = 100  # kept per review, worst first; the rest are counted
SECRETS, CODE, PACKAGES, HOLES = "Secrets", "Risky code", "Package changes", "Known holes"
PARTS = (SECRETS, CODE, PACKAGES, HOLES)
LEAK_CHECKS = "code.secret."


@dataclass
class Found:
    findings: list[FindingIn] = field(default_factory=list)
    scanners: dict[str, str] = field(default_factory=dict)  # tool -> what happened
    unchecked: list[str] = field(default_factory=list)  # the PARTS that couldn't be checked
    packages: PackageDiff | None = None


def _tool(
    out: Found,
    name: str,
    part: str,
    cmd: list[str],
    parse: Callable[[str], list[FindingIn]],
    ok_codes: tuple[int, ...] = (0, 1),
) -> list[FindingIn]:
    """One scanner through the code scan's runner. Missing, failed or unreadable: its part is
    listed as not checked and nothing is found (it proves nothing)."""
    try:
        raw = code_scan.run_tool(cmd, ok_codes=ok_codes)
        if raw is None:
            out.scanners[name] = "not installed"
        else:
            found = parse(raw)
            out.scanners[name] = f"ran: {sum(f.severity != Severity.ok for f in found)} found"
            return found
    except (RuntimeError, subprocess.TimeoutExpired) as exc:
        out.scanners[name] = f"failed: {str(exc)[:200]}"
    except (ValueError, KeyError) as exc:
        out.scanners[name] = f"unreadable output: {exc}"
    out.unchecked.append(part)
    return []


def _package_diff(out: Found, repo: str, head: Path, base: Path) -> dict[str, Any] | None:
    """Fill out.packages from the two SBOMs. Returns the head's SBOM, or None without both."""
    new, out.scanners["trivy sbom (head)"] = code_scan.make_sbom(
        repo, str(head), [], code_dev_only.dev_packages(head)
    )
    old, out.scanners["trivy sbom (base)"] = code_scan.make_sbom(
        repo, str(base), [], code_dev_only.dev_packages(base)
    )
    if new is None or old is None:
        out.unchecked += [PACKAGES, HOLES]
        return None
    out.packages = package_diff(inventory.items_from_sbom(old), inventory.items_from_sbom(new))
    return new


def _is_new(f: FindingIn, new_keys: set[inventory.Key]) -> bool:
    ev = f.evidence or {}
    eco = str(ev.get("ecosystem") or "")
    name = inventory.norm_name(eco, str(ev.get("package") or ""))
    # A row can be about several versions of the package: new when any of them is.
    return any((eco, name, v) in new_keys for v in versions_of(ev))


def find(
    db: Session, app: App, repo_dir: Path, base_dir: Path, change: Change, work: Path
) -> Found:
    repo, root = str(app.repo), str(repo_dir)
    include = parse_repo_patterns(app.repo_include)
    exclude = parse_repo_patterns(app.repo_exclude) + read_ignore_file(base_dir)
    out = Found()
    out.findings += _tool(
        out,
        secret_tool.name(),
        SECRETS,
        code_scan.gitleaks_cmd(root, f"{change.base}..{change.head}"),
        code_scan.gitleaks_step(
            repo, repo_dir, in_scope=lambda file: path_in_scope(file, include, exclude)
        ),
    )
    go_cache = Path(get_settings().data_dir) / "go-cache"
    patterns = code_patterns.scan(
        repo_dir, repo, change.head, include, exclude, work, go_cache, only=change.lines
    )
    out.findings += patterns.findings
    out.scanners.update(patterns.scanners)
    if patterns.not_run:
        out.unchecked.append(CODE)
    sbom = _package_diff(out, repo, repo_dir, base_dir)
    if sbom is not None and out.packages is not None and out.packages.new_keys:
        intel = [ExploitData()]
        new_keys = out.packages.new_keys
        holes = _tool(
            out,
            "osv-scanner",
            HOLES,
            code_scan.osv_cmd(root),
            code_scan.osv_step(repo, root, intel),
            code_scan.OSV_OK,
        )
        _, live = inventory.exposure_keys(db, app.id)
        out.findings += code_deps.rank_by_exposure(
            [f for f in holes if _is_new(f, new_keys)],
            inventory.dev_keys(sbom),
            live,
            inventory.norm_name,
        )
    out.findings = [
        f
        for f in out.findings
        if f.severity != Severity.ok and code_scan.in_scope(f.evidence, include, exclude)
    ]
    out.findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.location or ""))
    return out


def item(f: FindingIn, change: Change) -> dict[str, Any]:
    """One finding as the review keeps it: what, where and how to fix, with the few facts the row
    shows. Never the evidence itself."""
    ev = f.evidence or {}
    file = code_scan.finding_file(ev)
    line = ev.get("line") if isinstance(ev.get("line"), int) else None
    leak = f.check_id.startswith(LEAK_CHECKS)
    return {
        "check_id": f.check_id,
        "code": resolve(f.check_id, f.category).code,
        "severity": str(f.severity),
        "title": f.title,
        "summary": f.summary or "",
        "fix": f.fix or "",
        "file": file,
        "line": line,
        "link": str(ev.get("link") or ""),
        # A place the pull request's diff shows: a line the change added, still there at the head.
        "in_diff": bool(
            line
            and "package" not in ev
            and line in change.lines.get(file, ())
            and (not leak or ev.get("in_newest_commit") is True)
        ),
        # A key: GitHub gets its type and place, never more.
        "leak": leak,
        "dev_only": bool(ev.get("dev_only")),
        "on_live_site": bool(ev.get("on_live_site")),
        "known_exploited": f.check_id == "code.exploited",
        "epss_percent": ev.get("epss_percent"),
    }


def stored(found: Found, change: Change) -> dict[str, Any]:
    """The review's result as saved on its row."""
    items = [item(f, change) for f in found.findings]
    unchecked = list(dict.fromkeys(found.unchecked))
    if change.cut:
        unchecked.append(f"Changed files past the first {MAX_FILES}")
    return {
        "base": change.base,
        "files": len(change.lines),
        "items": items[:MAX_ITEMS],
        "more_items": max(0, len(items) - MAX_ITEMS),
        "packages": found.packages.stored() if found.packages else None,
        "scanners": found.scanners,
        "unchecked": unchecked,
    }
