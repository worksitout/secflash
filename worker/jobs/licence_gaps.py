"""The packages an app's SBOM names no licence for, and what is known about them anyway. Only npm's
lockfile carries licences; pnpm, Yarn, Python and Go lockfiles don't, and trivy reads none without
installed packages. For npm and PyPI packages the gap is filled with the licence the registry lists
for the exact version in the lockfile (stored by the daily newest-version check, which sends
package names only). A version the registry's answer doesn't cover is not filled from another
version: it is counted as "licence not known", per ecosystem, like everything else. Never a guess.
Uses: app.services.inventory_sbom (the SBOM's graph), worker.jobs.threats.inventory (purls),
worker.jobs.code_licenses.
Used by: worker.jobs.code_scan.
"""

from dataclasses import dataclass, field
from typing import Any

from app.services.inventory_sbom import dependency_edges, reachable
from worker.jobs.code_licenses import FROM_REGISTRY
from worker.jobs.threats.inventory import from_purl

OTHER = "other"


@dataclass
class Gaps:
    # Licences from the registry, shaped like code_licenses' entries, with source FROM_REGISTRY.
    entries: list[dict[str, str]] = field(default_factory=list)
    unknown: dict[str, int] = field(default_factory=dict)  # ecosystem -> packages, no licence
    packages: int = 0  # every package in the SBOM

    @property
    def unknown_total(self) -> int:
        return sum(self.unknown.values())

    def note(self) -> str:
        """One plain sentence for a result that found nothing, or "" when every licence is known."""
        if not self.unknown:
            return ""
        per = ", ".join(f"{name} {n}" for name, n in sorted(self.unknown.items()))
        return (
            f"Licence not known for {self.unknown_total} of {self.packages} packages ({per}): "
            "their lockfiles name none, so this result says nothing about them."
        )


def _lockfiles(doc: dict[str, Any], rows: list[dict[str, Any]]) -> dict[str, str]:
    """Each package's ref to the lockfile it sits under: trivy makes one application component per
    lockfile, named after the file, with its packages below it."""
    edges = dependency_edges(doc)
    out: dict[str, str] = {}
    for c in rows:
        if c.get("type") != "application":
            continue
        ref = str(c.get("bom-ref"))
        for below in reachable(edges, edges.get(ref, [])):
            out.setdefault(below, str(c.get("name") or ""))
    return out


def read(doc: dict[str, Any] | None, known: dict[tuple[str, str], dict[str, str]]) -> Gaps:
    """known: (ecosystem, name) to the licence a registry lists per version
    (latest.known_licences). Only the package's own version counts."""
    found = (doc or {}).get("components")
    rows = [c for c in (found if isinstance(found, list) else []) if isinstance(c, dict)]
    files = _lockfiles(doc or {}, rows)
    out = Gaps()
    seen: set[str] = set()
    for c in rows:
        ref = str(c.get("bom-ref"))
        if c.get("type") != "library" or ref in seen:
            continue
        seen.add(ref)
        out.packages += 1
        if c.get("licenses"):
            continue
        purl = c.get("purl")
        parsed = from_purl(purl) if isinstance(purl, str) else None
        licence = (known.get(parsed[:2]) or {}).get(parsed[2]) if parsed else None
        if parsed and licence:
            out.entries.append(
                {
                    "file": files.get(ref, ""),
                    "package": parsed[1],
                    "version": parsed[2],
                    "license": licence,
                    "source": FROM_REGISTRY,
                }
            )
        else:
            ecosystem = parsed[0] if parsed else OTHER
            out.unknown[ecosystem] = out.unknown.get(ecosystem, 0) + 1
    return out
