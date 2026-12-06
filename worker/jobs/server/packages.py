"""Unpatched packages on the host: Trivy reads the package list host-audit sent, in a small
temporary root folder here in the worker, so host-audit needs no Trivy and the host is only read.
Only holes with a fix count. Serious ones get a row per package, a known-exploited one (CISA KEV) is
always critical, and the rest are one rolled-up row, so a box isn't buried in low-rated holes.

Trivy's vulnerability database (about 1.6 GB on disk, downloaded and refreshed by Trivy itself)
lives in the data folder. Every failure here is a note on the audit, never a failed audit.
Uses: trivy (subprocess), core.config, core.findings, worker.jobs.security.exploit_data.
Used by: worker.jobs.server.audit, worker.jobs.threats.inventory, tests/test_server_packages.py.
"""

import json
import os
import re
import shutil
import subprocess  # noqa: S404 (fixed binary, no shell)
import tempfile
from collections.abc import Iterable
from pathlib import Path, PurePosixPath
from typing import Any

from core.config import get_settings
from core.findings import Category, FindingIn, Severity
from worker.jobs.security import exploit_data

MAX_ROWS = 30
MAX_CVES = 5
TIMEOUT = 480  # with Lynis and AIDE at 600 s each, the audit stays inside the queue's stale limit
RANK = {"critical": 3, "high": 2, "medium": 1, "low": 0}
SEVERITY_NAMES = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium"}


# A versioned kernel package never upgrades in place: the fix is a newer kernel and a reboot.
KERNEL_PACKAGE = re.compile(r"^linux-(image|modules|headers|tools|cloud-tools)(-extra)?-\d")
KERNEL_FIX = (
    "sudo apt update && sudo apt full-upgrade, then reboot into the new kernel: sudo reboot"
)


class TrivyFailed(RuntimeError):
    pass


_SOURCE = re.compile(r"^(\S+)(?:\s+\((\S+)\))?$")


def dpkg_packages(status: str) -> list[tuple[str, str]]:
    """(name, version) of what's installed, from a dpkg status file: names and versions only.
    OSV lists Debian and Ubuntu holes under the source package ("openssl", not "libssl3"), so
    that's the name kept, with its version when the source's differs from the binary's."""
    out: set[tuple[str, str]] = set()
    for stanza in status.split("\n\n"):
        fields = dict(
            line.split(": ", 1) for line in stanza.splitlines() if ": " in line and line[0] != " "
        )
        name, version = fields.get("Package", ""), fields.get("Version", "")
        if not name or not version or not fields.get("Status", "").endswith(" installed"):
            continue
        source = _SOURCE.match(fields.get("Source", "").strip())
        if source:
            name, version = source[1], source[2] or version
        out.add((name, version))
    return sorted(out)


def osv_ecosystem(os_release: str) -> str | None:
    """OSV's name for this release ("Debian:12", "Ubuntu:24.04:LTS"), or None when it has none."""
    fields = dict(
        (k, v.strip().strip('"'))
        for k, _, v in (line.partition("=") for line in os_release.splitlines())
    )
    version = fields.get("VERSION_ID", "")
    family = {fields.get("ID", ""), *fields.get("ID_LIKE", "").split()}
    if not version:
        return None
    if "ubuntu" in family:
        lts = ":LTS" if "LTS" in fields.get("VERSION", "") else ""
        return f"Ubuntu:{version}{lts}"
    if "debian" in family and version.isdigit():
        return f"Debian:{version}"
    return None


def write_root(root: Path, files: dict[str, str]) -> None:
    """The files under root; a relative path that climbs out, or an absolute one, is dropped."""
    for rel, text in files.items():
        if rel.startswith("/") or ".." in PurePosixPath(rel).parts:
            continue
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def run_trivy(root: Path) -> dict[str, Any]:
    exe = shutil.which("trivy")
    if exe is None:
        raise TrivyFailed("Trivy isn't installed in the worker")
    cmd = [
        exe, "rootfs", "--scanners", "vuln", "--pkg-types", "os", "--ignore-unfixed",
        "--format", "json", "--quiet", "--skip-java-db-update", "--disable-telemetry",
        "--skip-version-check", "--timeout", f"{TIMEOUT - 30}s", str(root),
    ]  # fmt: skip
    env = {**os.environ, "TRIVY_CACHE_DIR": str(Path(get_settings().data_dir) / "trivy")}
    try:
        proc = subprocess.run(  # noqa: S603 (fixed binary and arguments)
            cmd, capture_output=True, text=True, timeout=TIMEOUT, check=False, env=env
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise TrivyFailed(f"Trivy didn't finish: {type(exc).__name__}") from exc
    if proc.returncode != 0:
        raise TrivyFailed(f"Trivy exited {proc.returncode}: {proc.stderr.strip()[-200:]}")
    try:
        report = json.loads(proc.stdout or "{}")
    except ValueError as exc:
        raise TrivyFailed("Trivy's report couldn't be read") from exc
    return report if isinstance(report, dict) else {}


def exploited_cves(cves: Iterable[str]) -> set[str]:
    """The CVEs on CISA's known-exploited list; empty when that data isn't there yet."""
    wanted = list(cves)
    try:
        return {str(e["cve"]) for e in exploit_data.load(wanted).exploited(wanted)}
    except Exception:  # noqa: BLE001 (the severity only falls back to Trivy's own rating)
        return set()


def _packages(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Per package: one entry per fixable hole, the same hole listed twice counted once."""
    out: dict[str, dict[str, Any]] = {}
    for result in report.get("Results") or []:
        for vuln in result.get("Vulnerabilities") or []:
            name, cve = str(vuln.get("PkgName", "")), str(vuln.get("VulnerabilityID", ""))
            if not name or not cve or not vuln.get("FixedVersion"):
                continue
            row = out.setdefault(
                name,
                {
                    "installed": str(vuln.get("InstalledVersion", "")),
                    "fixed": str(vuln.get("FixedVersion", "")),
                    "holes": {},
                },
            )
            row["holes"][cve] = SEVERITY_NAMES.get(str(vuln.get("Severity")), "low")
    return out


def _row(name: str, pkg: dict[str, Any], exploited: set[str]) -> dict[str, Any]:
    holes: dict[str, str] = pkg["holes"]
    ordered = sorted(holes, key=lambda c: (-RANK[holes[c]], c))
    return {
        "package": name,
        "installed": pkg["installed"],
        "fixed": pkg["fixed"],
        "worst": holes[ordered[0]],
        "holes": len(holes),
        "cves": ordered[:MAX_CVES],
        "known_exploited": sorted(set(holes) & exploited),
    }


def _sort_key(row: dict[str, Any]) -> tuple[bool, int, int, str]:
    return (not row["known_exploited"], -RANK[row["worst"]], -row["holes"], row["package"])


def _finding(row: dict[str, Any], host: str) -> FindingIn:
    name, n = row["package"], row["holes"]
    critical = row["worst"] == "critical" or bool(row["known_exploited"])
    exploited = " One is being exploited in the wild." if row["known_exploited"] else ""
    return FindingIn(
        check_id=f"server.package.{name}",
        category=Category.security,
        severity=Severity.critical if critical else Severity.medium,
        title=f"{name}: {n} security hole{'s' if n != 1 else ''} with a fix",
        location=host,
        summary=f"Installed {row['installed']}, fixed in {row['fixed']}.{exploited}",
        evidence={
            "cves": row["cves"],
            "known_exploited": row["known_exploited"],
            "installed": row["installed"],
            "fixed": row["fixed"],
        },
        fix=(
            KERNEL_FIX
            if KERNEL_PACKAGE.match(name)
            else f"sudo apt update && sudo apt install --only-upgrade {name}"
        ),
    )


def findings_from_report(
    report: dict[str, Any], host: str
) -> tuple[list[FindingIn], dict[str, Any]]:
    packages = _packages(report)
    every = {cve for pkg in packages.values() for cve in pkg["holes"]}
    exploited = exploited_cves(every) if every else set()
    rows = sorted((_row(name, pkg, exploited) for name, pkg in packages.items()), key=_sort_key)
    counts = dict.fromkeys(RANK, 0)
    for pkg in packages.values():
        for severity in pkg["holes"].values():
            counts[severity] += 1
    serious = [r for r in rows if r["known_exploited"] or RANK[r["worst"]] >= RANK["high"]]
    findings = [_finding(r, host) for r in serious[:MAX_ROWS]]
    others = len(rows) - len(serious)
    if others:
        findings.append(
            FindingIn(
                check_id="server.packages.other",
                category=Category.security,
                severity=Severity.info,
                title=f"{others} more package{'s' if others != 1 else ''} with lesser fixes",
                location=host,
                summary="Security fixes rated medium or low.",
                evidence={"packages": others},
                fix="sudo apt update && sudo apt upgrade",
            )
        )
    data = {
        "checked": True,
        "fixable": sum(counts.values()),
        "counts": counts,
        "known_exploited": len(exploited),
        "packages": len(rows),
        "top": rows[:MAX_ROWS],
    }
    return findings, data


def check(raw: dict[str, Any], host: str) -> tuple[list[FindingIn], dict[str, Any]]:
    """raw is host-audit's package_files answer."""
    if not raw.get("supported"):
        reason = "This server doesn't use Debian or Ubuntu packages."
        return [], {"checked": False, "reason": reason}
    with tempfile.TemporaryDirectory(prefix="secflash-packages-") as tmp:
        root = Path(tmp)
        write_root(root, dict(raw.get("files") or {}))
        try:
            report = run_trivy(root)
        except TrivyFailed as exc:
            return [], {"checked": False, "reason": str(exc)[:300]}
    return findings_from_report(report, host)
