"""Go's call check in the code scan. OSV-Scanner runs govulncheck on Go modules when the go tool is
on PATH and says, per advisory, whether the app's code calls the broken function. go_env sets up
that run: the image's own Go, modules read through Google's module proxy into a folder deleted
after the scan, no version-control fetches, no C compiler, so nothing from the repo runs.
call_state reads the answer. Rust's call check stays off: it runs build scripts.
Uses: core.config. Used by: worker.jobs.code_scan (run_tool), worker.jobs.code_deps.
"""

import os
from pathlib import Path
from typing import Any

from core.config import get_settings

CALLED, NOT_CALLED = "called", "not_called"
CAPPED = "your code never calls the broken function (Go call check)"
GO_PROXY = "https://proxy.golang.org"


def go_env(gopath: Path) -> dict[str, str]:
    """The environment for an OSV-Scanner run. Modules come only from the module proxy (no
    "direct" fallback, no git or other version control), checked against Go's checksum
    database; the module folder is writable so it can be deleted, and the build cache is the
    one gosec keeps between scans."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GOFLAGS", "GOPRIVATE"))}
    return {
        **env,
        "GOTOOLCHAIN": "local",
        "GOPROXY": GO_PROXY,
        "GONOPROXY": "",
        "GONOSUMDB": "",
        "GOVCS": "*:off",
        "GOWORK": "off",
        "GOENV": "off",
        "CGO_ENABLED": "0",
        "GOFLAGS": "-modcacherw",
        "GOCACHE": str(Path(get_settings().data_dir) / "go-cache"),
        "GOPATH": str(gopath),
        "GOMODCACHE": str(gopath / "mod"),
        "GOMEMLIMIT": "1024MiB",
    }


def _symbols(ids: list[str], vulns: list[dict[str, Any]]) -> bool:
    """Whether the advisories name the broken functions (`ecosystem_specific.imports[].symbols`).
    One that names none has no call graph behind govulncheck's answer."""
    for vuln in vulns:
        if vuln.get("id") not in ids:
            continue
        for affected in vuln.get("affected") or []:
            for imp in (affected.get("ecosystem_specific") or {}).get("imports") or []:
                if imp.get("symbols"):
                    return True
    return False


def call_state(groups: list[dict[str, Any]], vulns: list[dict[str, Any]] | None = None) -> str:
    """called, not_called or "" (no answer) for one package version, from the
    `experimental_analysis` OSV-Scanner adds to each group of advisories. Called when any of its
    holes is called. Not called only when every group with a Go vulndb id (GO-...) said "not
    called" and its advisory names the broken functions: govulncheck knows only those, so a
    group with no GO- id (an advisory the Go team doesn't list) is left out once a GO- group has
    answered. With `vulns` (the package's advisories) a "not called" on an advisory that names
    no function counts as no answer."""
    has_go = any(str(i).startswith("GO-") for g in groups for i in g.get("ids") or [])
    called = unknown = answered = False
    for group in groups:
        analysis = group.get("experimental_analysis") or {}
        ids = group.get("ids") or []
        said = [bool((a or {}).get("called")) for i, a in analysis.items() if i in ids]
        if any(said):
            called = True
        elif not said:
            if not has_go or any(str(i).startswith("GO-") for i in ids):
                unknown = True  # a group govulncheck should have answered
        elif vulns is not None and not _symbols(ids, vulns):
            unknown = True
        else:
            answered = True
    if called:
        return CALLED
    return "" if unknown or not answered else NOT_CALLED


def skipped_groups(groups: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The groups call_state left out: no GO- id and no answer, while a GO- group answered.
    govulncheck can't see them (gin's CVE-2023-26125 sits in its default router), so a "not
    called" must not lower the package below their own rating."""
    if not any(str(i).startswith("GO-") for g in groups for i in g.get("ids") or []):
        return []
    out = []
    for group in groups:
        ids = group.get("ids") or []
        analysis = group.get("experimental_analysis") or {}
        if not any(str(i).startswith("GO-") for i in ids) and not any(i in ids for i in analysis):
            out.append(group)
    return out
