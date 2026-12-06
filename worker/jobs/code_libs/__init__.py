"""Copied JavaScript libraries, part of the code scan (SF-SEC-780): a library someone saved into
the repo as a file (public/js/jquery-1.12.4.min.js), in a version with published holes. Package
scanners miss these: no package list names a copied file. Library, version and the vulnerable
ranges come from the retire.js data file the live site's check already ships (one loader, one
copy); only the data is used, not the retire.js program.
Which files: .js files in scope that look like a released build (minified, a banner, a licence
comment in a static folder), are named after a library, or carry a version in their path; a
vendor folder inside the files a site serves (public/assets/vendor) counts as in scope even
though the default scope leaves out vendor folders (a package manager's): read and reported by
one test, core.repo_scope.served_vendor. A
library is taken as found when the file name or the top of the file says so, or when the content
does and the file is named after it. A bundle that merely has a library somewhere inside is left
alone: its packages are the dependency scan's. One issue per library per file, medium at most (the
repo does not show whether a page loads the file). The patterns run in a separate program under
time limits (guard.py); a file given up on keeps its old issue open.
Uses: .guard, worker.jobs.security.retire, worker.jobs.code_patterns.files, core.codes,
core.findings, core.repo_scope. Used by: worker.jobs.code_text (a reader).
"""

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

from core.codes.repo_libs import PREFIX
from core.findings import SEVERITY_RANK, Category, FindingIn, Severity
from core.repo_scope import path_in_scope, served_vendor, without_default_vendor
from worker.jobs.code_libs import guard
from worker.jobs.code_patterns.files import head_of, minified, vendored, walk
from worker.jobs.security import retire

MAX_FILES = 1500  # files handed to the matcher; the rest are not read
MAX_PATH = 300
MAX_LISTED = 30  # issues; the rest are counted in the status line
HEAD = 2048  # a match this near the top is the file saying what it is
MIN_SUFFIXES = (".min.js", "-min.js")
# Words a file name adds to a version ("3.5.1.slim.min"): the file's, not the version's.
_BUILD_WORDS = re.compile(
    r"(?:[.-](?:min|slim|bundle|esm|umd|prod|production|dev|development|pack|packed|full|debug))+$"
)
_VERSION = re.compile(r"\d+(?:\.\d+){1,3}(?:[-.]?(?:alpha|beta|rc|pre|a|b)[-.]?\d*)?")
_VERSION_IN_PATH = re.compile(r"\d\.\d")
_SEP = re.compile(r"[._-]+")
HOW = {
    "top": "the comment at the top of the file",
    "content": "its content, in a file named after the library",
    "filename": "the file name",
    "uri": "the folder it is in",
}
RANK = {"top": 0, "content": 1, "filename": 2, "uri": 3}
SEVERITY = {"low": Severity.info}  # everything else is medium


@dataclass
class LibScan:
    findings: list[FindingIn] = field(default_factory=list)
    status: str = ""  # what happened, for the scanners list
    unread: set[str] = field(default_factory=set)  # files left out, given up on or not readable
    libraries: list[dict[str, Any]] = field(default_factory=list)  # every copy recognised

    def keep_open(self, check_id: str, evidence: dict[str, Any] | None) -> bool:
        """Whether an open issue this scan didn't report must stay open: its file wasn't read."""
        return check_id.startswith(PREFIX) and (evidence or {}).get("file") in self.unread


def clean_version(raw: str) -> str | None:
    """The version without what the file name added, or None when it isn't one ("3rdparty")."""
    version = _BUILD_WORDS.sub("", raw.lower())
    return version if _VERSION.fullmatch(version) else None


def _plain(name: str) -> str:
    """A library or file name without marks and without a "js" ending (moment.js -> moment)."""
    flat = re.sub(r"[^a-z0-9]", "", name.lower())
    return flat[:-2] if flat.endswith("js") and len(flat) > 4 else flat


def _names() -> dict[str, set[str]]:
    """Library -> the plain names a file can carry for it (its own and its npm name)."""
    return {
        library: {_plain(library), _plain(str(comp.get("npmname") or library))}
        for library, comp in retire.load_repo().items()
    }


def named_after(rel: str, names: dict[str, set[str]]) -> set[str]:
    """The libraries this file is named after: jquery.min.js, jquery-ui-1.12.1.js (jquery-ui and
    jquery), Chart.js. The name has to start with the library's."""
    base = rel.rsplit("/", 1)[-1].lower().removesuffix(".js")
    parts = [p for p in _SEP.split(base) if p]
    starts = {_plain("".join(parts[:n])) for n in range(1, len(parts) + 1)}
    return {library for library, plain in names.items() if plain & starts}


def candidates(
    root: Path, include: list[str], exclude: list[str], names: dict[str, set[str]]
) -> tuple[list[tuple[str, bool]], set[str]]:
    """((file, read its content?) pairs worth a look, files past the cap). Content is read for a
    file that looks like a released build or is named after a library; a file with only a
    version in its path gets its name looked at."""
    picked: list[tuple[str, bool]] = []
    over: set[str] = set()
    # A "vendor" folder inside the files a site serves (public/assets/vendor/jquery) holds the
    # copied libraries this check is for: the default exclude of vendor folders (a package
    # manager's) does not apply there (core.repo_scope.served_vendor; code_scope reports by the
    # same test, so what is read here is not dropped at the end).
    for rel in walk(root, without_default_vendor(exclude)):
        if not rel.lower().endswith(".js") or len(rel) > MAX_PATH:
            continue
        if not path_in_scope(rel, include, exclude) and not served_vendor(rel, include, exclude):
            continue
        path = root / rel
        if path.is_symlink() or not path.is_file():
            continue
        try:
            head = head_of(path)
        except OSError:
            over.add(rel)
            continue
        content = (
            rel.lower().endswith(MIN_SUFFIXES)
            or minified(head)
            or vendored(head, rel)
            or bool(named_after(rel, names))
        )
        if not content and not _VERSION_IN_PATH.search(rel):
            continue
        if len(picked) >= MAX_FILES:
            over.add(rel)
        else:
            picked.append((rel, content))
    return picked, over


def decide(
    rel: str, seen: list[dict[str, Any]], names: dict[str, set[str]]
) -> dict[str, tuple[str, str]]:
    """Library -> (version, how it was recognised) for one file, from what the patterns matched.
    A content match far into a file not named after the library is a bundle that has the
    library inside, not a copy of it: left out."""
    named = named_after(rel, names)
    best: dict[str, tuple[int, str, str]] = {}
    for hit in seen:
        library, version = str(hit.get("library")), clean_version(str(hit.get("version")))
        if version is None or library not in names:
            continue
        how = str(hit.get("how"))
        if how == "filecontent":
            if int(hit.get("at") or 0) < HEAD:
                how = "top"
            elif library in named:
                how = "content"
            else:
                continue
        if how in RANK and (library not in best or RANK[how] < best[library][0]):
            best[library] = (RANK[how], version, how)
    return {library: (version, how) for library, (_, version, how) in best.items()}


def _finding(
    rel: str, library: str, version: str, how: str, vulns: list[dict[str, Any]], repo: str, ref: str
) -> FindingIn:
    severity = max(
        (SEVERITY.get(str(v["severity"]), Severity.medium) for v in vulns),
        key=lambda s: SEVERITY_RANK[s],
    )
    cves = sorted({c for v in vulns for c in v["cve"]})
    fixed = max((v["below"] for v in vulns if v.get("below")), default="", key=_order)
    npm = retire.npm_name(library)
    holes = f"{len(vulns)} known hole{'s' if len(vulns) != 1 else ''}"
    link = f"https://github.com/{repo}/blob/{ref}/{quote(rel)}"
    return FindingIn(
        check_id=PREFIX + re.sub(r"[^a-z0-9]+", "-", library.lower()).strip("-"),
        category=Category.code,
        severity=severity,
        title=f"Copied {library} {version} with {holes}: {rel}",
        location=f"{repo}/{rel}#{library}",
        summary=f"This file is a copy of {library} {version}, a version with published security "
        f"holes. It was recognised by {HOW[how]}. A copied file is on no package list, so "
        "nothing else warns about it or updates it.",
        evidence={
            "file": rel,
            "library": library,
            "version": version,
            "recognised_by": how,
            "fixed_in": fixed or None,
            "cves": cves[:20],
            "issues": [v["summary"] for v in vulns if v["summary"]][:10],
            "package": npm,
            "commit": ref[:12],
            "link": link,
        },
        fix=f"Replace the file with {library}"
        + (f" {fixed} or later" if fixed else "'s current version")
        + f", or install it as a package (npm install {npm}@latest) so updates are tracked. "
        "If no page loads the file, delete it.",
    )


def _order(version: str) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", version)[:4])


def scan(root: Path, repo: str, ref: str, include: list[str], exclude: list[str]) -> LibScan:
    """Look for copied libraries in the tree. A file over the cap, one the matcher gave up on and
    one it couldn't read count as not read: their old issues stay open and nothing is passed."""
    out = LibScan()
    names = _names()
    files, over = candidates(root, include, exclude, names)
    out.unread |= over
    if not files:
        out.status = "no copied JavaScript libraries"
        return out
    got = guard.run(root, files)
    out.unread |= got.unread
    found: list[FindingIn] = []
    for rel, seen in sorted(got.seen.items()):
        for library, (version, how) in sorted(decide(rel, seen, names).items()):
            vulns = retire.vulnerabilities(library, version)
            out.libraries.append(
                {"file": rel, "library": library, "version": version, "known_issues": len(vulns)}
            )
            if vulns:
                found.append(_finding(rel, library, version, how, vulns, repo, ref))
    found.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.location))
    out.findings = found[:MAX_LISTED]
    # The ones past the list are found but not shown: their old issues stay open too.
    out.unread |= {str(f.evidence["file"]) for f in found[MAX_LISTED:]}
    if out.libraries and not found and not out.unread:
        out.findings.append(
            FindingIn(
                check_id=PREFIX + "none",
                category=Category.code,
                severity=Severity.ok,
                title="No copied JavaScript libraries with known holes",
                location=repo,
            )
        )
    copies = len(out.libraries)
    out.status = (
        f"ran: {len(files)} file{'s' if len(files) != 1 else ''} looked at, "
        f"{copies} librar{'ies' if copies != 1 else 'y'} recognised, {len(found)} found"
        + (f", {len(out.unread)} not read" if out.unread else "")
        + (f" (stopped: {got.stopped})" if got.stopped else "")
    )
    return out
