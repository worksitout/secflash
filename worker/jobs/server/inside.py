"""Inside server audit: turns host-audit's raw Lynis and AIDE output into findings.

- Lynis report.dat: the hardening index (0-100) goes in the audit data; each warning becomes a
  "fix soon" finding and each suggestion a "good to know" one (capped, worst first).
- AIDE: the first run only records a baseline. Later runs list files added, removed or changed
  since the last audit; any change becomes one "fix soon" finding listing the paths.
Uses: core.findings. Used by: worker.jobs.server.audit, tests/test_server_inside.py.
"""

import re
from typing import Any

from core.findings import Category, FindingIn, Severity

MAX_SUGGESTIONS = 25
MAX_PATHS = 50
HOST_PREFIX = "/host"
AIDE_SECTIONS = {
    "added entries:": "added",
    "removed entries:": "removed",
    "changed entries:": "changed",
}
AIDE_LINE = re.compile(r"^\S[^:]*:\s+(/\S.*)$")


def parse_lynis(report: str) -> tuple[int | None, list[dict[str, str]], list[dict[str, str]]]:
    """Returns (hardening index, warnings, suggestions); each item has test, text, details, fix."""
    index: int | None = None
    warnings: list[dict[str, str]] = []
    suggestions: list[dict[str, str]] = []
    for raw in report.splitlines():
        key, sep, value = raw.partition("=")
        if not sep:
            continue
        if key == "hardening_index" and value.strip().isdigit():
            index = int(value.strip())
        elif key in ("warning[]", "suggestion[]"):
            parts = (value.split("|") + ["", "", "", ""])[:4]
            item = {"test": parts[0], "text": parts[1], "details": parts[2], "fix": parts[3]}
            item = {k: ("" if v == "-" else v.strip()) for k, v in item.items()}
            (warnings if key == "warning[]" else suggestions).append(item)
    return index, warnings, suggestions


def _strip(path: str) -> str:
    path = path.strip()
    if path.startswith(HOST_PREFIX + "/"):
        return path[len(HOST_PREFIX) :]
    return path


def parse_aide(log: str) -> dict[str, list[str]]:
    """Paths per section ("added", "removed", "changed") from AIDE's plain-text report."""
    out: dict[str, list[str]] = {"added": [], "removed": [], "changed": []}
    section: str | None = None
    for raw in log.splitlines():
        line = raw.strip()
        if line.lower() in AIDE_SECTIONS:
            section = AIDE_SECTIONS[line.lower()]
            continue
        if line.lower().startswith("detailed information about changes"):
            section = None
        if section and (m := AIDE_LINE.match(line)):
            out[section].append(_strip(m.group(1)))
    return out


def _lynis_finding(item: dict[str, str], severity: Severity, host: str) -> FindingIn:
    text = item["text"] or item["test"]
    fix = item["fix"] or f"See https://cisofy.com/lynis/controls/{item['test']}/"
    return FindingIn(
        check_id=f"server.lynis.{item['test'] or 'unknown'}",
        category=Category.security,
        severity=severity,
        title=text,
        location=host,
        summary=(item["details"] and f"Details: {item['details']}") or "",
        evidence={"lynis_test": item["test"]},
        fix=fix,
    )


def lynis_findings(result: dict[str, Any], host: str) -> tuple[list[FindingIn], dict[str, Any]]:
    if result.get("error") or not result.get("report"):
        why = result.get("error") or "Lynis wrote no report"
        return [], {"lynis_error": str(why)[:300]}
    index, warnings, suggestions = parse_lynis(str(result["report"]))
    findings = [_lynis_finding(w, Severity.medium, host) for w in warnings]
    findings += [_lynis_finding(s, Severity.info, host) for s in suggestions[:MAX_SUGGESTIONS]]
    data = {
        "hardening_index": index,
        "lynis_warnings": len(warnings),
        "lynis_suggestions": len(suggestions),
    }
    return findings, data


def aide_findings(result: dict[str, Any], host: str) -> tuple[list[FindingIn], dict[str, Any]]:
    if result.get("error"):
        return [], {"aide_error": str(result["error"])[:300]}
    if result.get("baseline"):
        return [], {"aide_baseline": True}
    code = int(result.get("exit", 0) or 0)
    if code < 0 or code >= 14:  # 14+ is AIDE's own error range
        return [], {"aide_error": str(result.get("log", ""))[-300:] or f"AIDE exited {code}"}
    paths = parse_aide(str(result.get("log", "")))
    counts = {k: len(v) for k, v in paths.items()}
    data: dict[str, Any] = {"aide_baseline": False, "aide_changes": counts}
    total = sum(counts.values())
    if not total:
        return [], data
    listed = [f"{kind}: {p}" for kind, ps in paths.items() for p in ps][:MAX_PATHS]
    finding = FindingIn(
        check_id="server.aide.files_changed",
        category=Category.security,
        severity=Severity.medium,
        title=f"{total} system file{'s' if total != 1 else ''} changed since the last audit",
        location=host,
        summary=f"{counts['added']} added, {counts['removed']} removed, {counts['changed']} "
        "changed in /etc, the system programs, /boot or root's SSH keys. Updates and your own "
        "edits cause this too; anything you can't explain needs a look.",
        evidence={"paths": listed, **counts},
        fix="Check each path: an apt upgrade or your own config edit is fine. An unknown SSH key, "
        "cron job or changed program is not. The next audit compares against this one.",
    )
    return [finding], data


def findings_from_host_audit(
    raw: dict[str, Any], host: str
) -> tuple[list[FindingIn], dict[str, Any]]:
    findings: list[FindingIn] = []
    data: dict[str, Any] = {"inside": True}
    if "lynis" in raw:
        f, d = lynis_findings(raw["lynis"], host)
        findings += f
        data.update(d)
    if "aide" in raw:
        f, d = aide_findings(raw["aide"], host)
        findings += f
        data.update(d)
    return findings, data
