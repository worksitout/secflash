"""Licences and the SBOM of the code scan. Licences come from trivy's offline licence scanner and
(trivy needs installed node_modules for npm) from the licence npm writes into package-lock.json;
entries marked FROM_REGISTRY (worker.jobs.licence_gaps) are a registry's answer for that exact
version, and say so. Copyleft becomes one finding per licence (strong SF-SEC-714, weak SF-SEC-715),
never critical and never legal advice. The SBOM is trivy's CycloneDX output with those npm licences
filled in and the development-only packages marked.
Uses: core.findings, core.repo_scope, threats.inventory (purl names). Used by: worker.jobs
(code_scan, code_dev_only, licence_gaps, threats.latest).
"""

import json
import os
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from core.findings import Category, FindingIn, Severity
from core.repo_scope import path_in_scope
from worker.jobs.threats import inventory

NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json")
MAX_LOCK_BYTES = 30_000_000
MAX_LISTED = 50
# SPDX ids, and the long names PyPI's classifiers use.
_WEAK = re.compile(
    r"^(LGPL|(GNU )?LESSER GENERAL PUBLIC|GNU LIBRARY|MPL|MOZILLA PUBLIC|EPL|ECLIPSE PUBLIC|CDDL|"
    r"CPL|MS-RL|CC-BY-SA)"
)
_STRONG = re.compile(
    r"^(AGPL|GPL|GNU GPL|GNU (AFFERO )?GENERAL PUBLIC|SSPL|SERVER SIDE PUBLIC|EUPL|"
    r"EUROPEAN UNION PUBLIC|OSL|RPL|CPAL|SLEEPYCAT)"
)
KIND_LABEL = {"strong": "strong copyleft", "weak": "weak copyleft"}
NOT_ADVICE = "This is not legal advice: check the licence text, or ask a lawyer when it matters."
CHOICE_LOCKS = ("composer.lock",)  # lockfiles where a package's list of licences is a choice
FROM_REGISTRY = "registry"  # an entry's "source": what the registry lists for that version
REGISTRY_NOTE = (
    " For {n} of them the lockfile names no licence: this is the one the public registry lists "
    "for the exact version you use."
)


def _one(lic: str) -> str | None:
    u = lic.upper().strip()
    if "GPL" in u and "EXCEPTION" in u:
        return "weak"  # GPL with a classpath or linking exception: like LGPL in practice
    if _WEAK.match(u):
        return "weak"
    if _STRONG.match(u):
        return "strong"
    return None


def classify(expr: str) -> str | None:
    """'strong', 'weak' or None (permissive or unknown) for a licence or SPDX expression. With OR
    you may pick, so the freest choice counts; with AND every part applies, so the strictest."""
    flat = expr.replace("(", " ").replace(")", " ")
    kinds = []
    for alt in re.split(r"\s+OR\s+", flat, flags=re.IGNORECASE):
        parts = [_one(p) for p in re.split(r"\s+AND\s+", alt.strip(), flags=re.IGNORECASE)]
        kinds.append("strong" if "strong" in parts else "weak" if "weak" in parts else None)
    if not kinds or None in kinds:
        return None
    return "weak" if "weak" in kinds else "strong"


def trivy_entries(report: dict[str, Any]) -> list[dict[str, str]]:
    """Package licences from `trivy fs --scanners license --format json`. Loose licence files
    (Class license-file, like the repo's own LICENSE) are the app's own code, not dependencies.
    trivy gives one row per licence. For a Composer package several licences are a choice (its
    schema says so), so they become one "A OR B" entry and classify() takes the freest; for
    other ecosystems a list can also mean "all of them", so each row is still judged alone."""
    out: list[dict[str, str]] = []
    choice: dict[tuple[str, str], dict[str, str]] = {}
    for result in report.get("Results") or []:
        if result.get("Class") != "license":
            continue
        for lic in result.get("Licenses") or []:
            if not (lic.get("PkgName") and lic.get("Name")):
                continue
            entry = {
                "file": str(lic.get("FilePath") or result.get("Target") or ""),
                "package": str(lic["PkgName"]),
                "version": "",
                "license": str(lic["Name"]),
            }
            if entry["file"].rsplit("/", 1)[-1] in CHOICE_LOCKS:
                first = choice.setdefault((entry["file"], entry["package"]), entry)
                if first is not entry:
                    if entry["license"] not in first["license"].split(" OR "):
                        first["license"] += " OR " + entry["license"]
                    continue
            out.append(entry)
    return out


def npm_license(entry: dict[str, Any]) -> str:
    lic = entry.get("license")
    if isinstance(lic, dict):
        lic = lic.get("type")
    if not lic and isinstance(entry.get("licenses"), list):  # old package.json style
        names = [str(x.get("type") if isinstance(x, dict) else x) for x in entry["licenses"]]
        lic = " OR ".join(n for n in names if n)
    return str(lic or "").strip()


def npm_entries(repo_dir: Path) -> list[dict[str, str]]:
    """Package licences npm (7 and later) writes into package-lock.json. The root entry is the app
    itself and linked entries are its own workspace packages: neither is a dependency."""
    out = []
    locks = []
    for top, dirs, files in os.walk(repo_dir):
        dirs[:] = sorted(d for d in dirs if d not in (".git", "node_modules"))
        locks += [Path(top) / f for f in sorted(files) if f in NPM_LOCKS]
    for path in locks:
        rel = path.relative_to(repo_dir)
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_LOCK_BYTES:
            continue
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        packages = doc.get("packages") if isinstance(doc, dict) else None
        for key, entry in (packages or {}).items():
            if not key or not isinstance(entry, dict) or entry.get("link"):
                continue
            lic = npm_license(entry)
            if lic:
                out.append(
                    {
                        "file": rel.as_posix(),
                        "package": str(entry.get("name") or key.rsplit("node_modules/", 1)[-1]),
                        "version": str(entry.get("version") or ""),
                        "license": lic,
                    }
                )
    return out


def _summary(kind: str, lic: str) -> str:
    if kind == "strong":
        return (
            f"{lic} is a strong copyleft licence: if you give others software built with these "
            "packages (and for AGPL or SSPL, even let people use it over the network), you may "
            f"have to share your own source under the same licence. {NOT_ADVICE}"
        )
    return (
        f"{lic} is a weak copyleft licence: changes to these packages' own files must be shared "
        f"under it, but your code that only uses them usually doesn't. {NOT_ADVICE}"
    )


def _fix(kind: str) -> str:
    if kind == "strong":
        return (
            "Check whether you distribute the app or (for AGPL/SSPL) run it as a service for "
            "others. If so, replace these packages with permissively licensed ones, or make sure "
            "you can meet the licence (publish your source under it)."
        )
    return (
        "Usually fine to keep. Don't copy these packages' code into your own files, and share any "
        "changes you make to them."
    )


def _listed(package: str, version: str, file: str, asked: bool) -> str:
    """ "lodash 4.17.21 (pnpm-lock.yaml, licence from the registry)"."""
    where = ", ".join(w for w in (file, "licence from the registry" if asked else "") if w)
    return f"{package}{' ' + version if version else ''}" + (f" ({where})" if where else "")


def license_findings(
    entries: list[dict[str, str]], repo: str, include: list[str], exclude: list[str]
) -> list[FindingIn]:
    """One finding per copyleft licence, listing its packages (files outside the repo scope are
    left out first)."""
    by_lic: dict[tuple[str, str], dict[tuple[str, str], str]] = defaultdict(dict)
    registry: set[tuple[str, str, str]] = set()
    for e in entries:
        if not path_in_scope(e["file"], include, exclude):
            continue
        kind = classify(e["license"])
        if kind is None:
            continue
        by_lic[(kind, e["license"])].setdefault((e["package"], e["file"]), e["version"])
        if e.get("source") == FROM_REGISTRY:
            registry.add((e["license"], e["package"], e["file"]))
    out = []
    for (kind, lic), pkgs in sorted(by_lic.items()):
        names = sorted({p for p, _ in pkgs})
        asked = {(p, f) for p, f in pkgs if (lic, p, f) in registry}
        listed = [_listed(p, v, f, (p, f) in asked) for (p, f), v in sorted(pkgs.items())]
        n = len(names)
        out.append(
            FindingIn(
                check_id=f"code.license.{kind}",
                category=Category.code,
                severity=Severity.medium if kind == "strong" else Severity.info,
                title=f"{n} dependenc{'ies' if n != 1 else 'y'} under {lic}",
                location=f"{repo}#license:{lic}",
                summary=_summary(kind, lic) + (REGISTRY_NOTE.format(n=len(asked)) if asked else ""),
                evidence={
                    "license": lic,
                    "kind": KIND_LABEL[kind],
                    "package_count": n,
                    "packages": listed[:MAX_LISTED],
                    "lockfiles": sorted({f for _, f in pkgs if f}),
                    **({"from_registry": len(asked)} if asked else {}),
                    "legal_advice": "No. " + NOT_ADVICE,
                },
                fix=_fix(kind),
            )
        )
    return out


def passed_items(found: list[FindingIn], not_known: int = 0, note: str = "") -> list[FindingIn]:
    """Passing items for the licence kinds nothing was found for. Only call when trivy's licence
    scan ran: without it, finding nothing proves nothing. not_known is how many packages have no
    licence we could read (note: licence_gaps.Gaps.note, with the count per ecosystem). It goes
    into the title, which is all a report shows of a pass, so a pass never looks too wide."""
    seen = {f.check_id for f in found}
    rest = f", licence not known for {not_known} package{'s' if not_known != 1 else ''}"
    out = []
    for kind, words in (("strong", "strong copyleft"), ("weak", "weak copyleft")):
        if f"code.license.{kind}" not in seen:
            out.append(
                FindingIn(
                    check_id=f"code.license.{kind}",
                    category=Category.code,
                    severity=Severity.ok,
                    title=f"No dependencies under a {words} licence found"
                    + (rest if not_known else ""),
                    summary=note,
                )
            )
    return out


# --- SBOM ------------------------------------------------------------------------------------


def npm_dev_packages(repo_dir: Path) -> set[tuple[str, str]]:
    """(name, version) of npm packages the lockfile marks `dev: true` and that no lockfile also
    lists as a normal dependency. trivy's SBOM does not carry this flag, so it is read here."""
    dev: set[tuple[str, str]] = set()
    shipped: set[tuple[str, str]] = set()
    for top, dirs, files in os.walk(repo_dir):
        dirs[:] = sorted(d for d in dirs if d not in (".git", "node_modules"))
        for f in sorted(files):
            path = Path(top) / f
            if f not in NPM_LOCKS or path.is_symlink() or path.stat().st_size > MAX_LOCK_BYTES:
                continue
            try:
                doc = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            packages = doc.get("packages") if isinstance(doc, dict) else None
            for key, entry in (packages or {}).items():
                if not key or not isinstance(entry, dict) or entry.get("link"):
                    continue
                name = str(entry.get("name") or key.rsplit("node_modules/", 1)[-1])
                (dev if entry.get("dev") is True else shipped).add(
                    (name, str(entry.get("version") or ""))
                )
    return dev - shipped


def _license_of(lic: str) -> dict[str, Any]:
    if re.search(r"\s(OR|AND|WITH)\s", lic):
        return {"expression": lic}
    return {"license": {"name": lic}}


def sbom_doc(
    raw: str,
    repo: str,
    root: str,
    npm: list[dict[str, str]],
    dev: set[tuple[str, str, str]] | None = None,
) -> dict[str, Any]:
    """trivy's CycloneDX SBOM, named after the repo (not the temporary folder it was cloned to),
    with npm packages' licences from the lockfile where trivy had none and a `secflash:dev`
    property on the packages in dev: (ecosystem, name, version) as worker.jobs.code_dev_only
    reads them from the lockfiles (trivy's SBOM does not say). Raises ValueError for anything
    that isn't CycloneDX."""
    text = raw.replace(root.rstrip("/") + "/", "").replace(root.rstrip("/"), repo)
    doc = json.loads(text)
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise ValueError("not a CycloneDX SBOM")
    meta = doc.setdefault("metadata", {})
    if isinstance(meta.get("component"), dict):
        meta["component"]["name"] = repo
    lic = {(e["package"], e["version"]): e["license"] for e in npm if e["version"]}
    for c in doc.get("components") or []:
        purl = str(c.get("purl", ""))
        found_at = inventory.from_purl(purl) if dev else None
        if found_at and dev:
            ecosystem, name, version = found_at
            if (ecosystem, inventory.norm_name(ecosystem, name), version) in dev:
                c.setdefault("properties", []).append({"name": "secflash:dev", "value": "true"})
        if not purl.startswith("pkg:npm/") or c.get("licenses"):
            continue
        found = lic.get((str(c.get("name", "")), str(c.get("version", ""))))
        if c.get("group"):  # scoped packages: group "@scope", name "pkg"
            found = lic.get((f"{c['group']}/{c.get('name', '')}", str(c.get("version", ""))))
        if found:
            c["licenses"] = [_license_of(found)]
    return doc


def sbom_counts(doc: dict[str, Any]) -> tuple[int, int]:
    """(packages, different licences) in a CycloneDX SBOM."""
    libs = [c for c in doc.get("components") or [] if c.get("type") == "library"]
    names: set[str] = set()
    for c in libs:
        for item in c.get("licenses") or []:
            body = item.get("license") or {}
            name = item.get("expression") or body.get("id") or body.get("name")
            if name:
                names.add(str(name))
    return len(libs), len(names)
