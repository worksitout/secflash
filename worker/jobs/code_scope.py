"""Which code findings a scan reports, by the file they are about. A finding in a file outside the
app's repo scope is left out; so is one in a development file (core.repo_scope.DEV_FILE_PATTERNS:
dev container, end-to-end test stack, dev compose files). Three kinds count there too, at their
full rating: a leaked key of a known kind, malware and an exploited hole. A known hole in a
package of a development file's lockfile is true but not the app's: kept as info, and says so.
A finding in a helper-script folder at the repo root is kept one step lower and says so: the
folder's name doesn't say whether it runs in production. The same for helper code the pattern
scan marked inside the repo (a package's scripts/ folder, a command-line tool, a build script).
A copied library in a vendor folder inside the served files is reported although the default
list leaves out vendor folders: the test the library check read it by (repo_scope.served_vendor).
Uses: core.codes.repo_libs, core.findings, core.repo_scope, core.secret_places.
Used by: worker.jobs.code_scan (which re-exports finding_file and in_scope), tests.
"""

from typing import Any

from core.codes.repo_libs import PREFIX as JSLIB
from core.findings import FindingIn, Severity
from core.repo_scope import helper_folder, helper_words, path_in_scope, served_vendor
from core.secret_places import places

DEPENDENCY = "code.dependency"
LOWER = {Severity.critical: Severity.medium, Severity.medium: Severity.info}
HELPER_NOTE = (
    " It is in {folder}/, {what}: we couldn't tell whether it runs in "
    "production, so it is rated one step lower."
)
DEV_NOTE = " Development file: {file} is for development or tests, not part of what ships."


def finding_file(evidence: dict[str, Any] | None) -> str:
    """The repo file a code finding is about (the lockfile for a dependency)."""
    ev = evidence or {}
    return str(ev.get("file") or ev.get("lockfile") or "")


def _files(evidence: dict[str, Any] | None) -> list[str]:
    return [str(p["file"]) for p in places(evidence)] or [finding_file(evidence)]


def in_scope(
    evidence: dict[str, Any] | None, include: list[str], exclude: list[str], check_id: str = ""
) -> bool:
    """Whether a code finding is in the scan scope: its file is, or, for a key found in several
    places, the file of any one of them (out of scope only when every place is). A copied
    library in a vendor folder inside the served files is in scope by the same test the check
    used to read it (core.repo_scope.served_vendor): only the default `vendor` line gives way."""
    files = _files(evidence)
    if any(path_in_scope(file, include, exclude) for file in files):
        return True
    return check_id.startswith(JSLIB) and any(
        served_vendor(file, include, exclude) for file in files
    )


def counts_anywhere(check_id: str) -> bool:
    """A leaked key of a known kind (not the generic pattern), malware and an exploited hole are
    a problem in a development file too."""
    if check_id.startswith("code.secret."):
        return not check_id.startswith("code.secret.generic")
    return check_id in ("code.malicious", "code.exploited")


def reported(
    check_id: str,
    evidence: dict[str, Any] | None,
    include: list[str],
    exclude: list[str],
    dev: list[str],
) -> bool:
    """in_scope, with the development files (dev) left out too for every kind of finding that
    is about what ships. A package hole stays (by_place rates it info)."""
    kept_in_dev = counts_anywhere(check_id) or check_id == DEPENDENCY
    return in_scope(evidence, include, exclude if kept_in_dev else exclude + dev, check_id)


def _noted(f: FindingIn, severity: Severity, note: str, **evidence: Any) -> FindingIn:
    return f.model_copy(
        update={
            "severity": severity,
            "summary": ((f.summary or "") + note).strip(),
            "evidence": {**(f.evidence or {}), **evidence},
        }
    )


def by_place(findings: list[FindingIn], dev: list[str]) -> list[FindingIn]:
    """The findings rated by where their file is. A package hole in a development file's
    lockfile is info. A finding whose every file is in a helper-script folder is one step lower.
    Both say why in the summary and the evidence; the check id and location stay, so a stored
    issue is updated in place. Keys, malware and exploited holes keep their rating."""
    out = []
    for f in findings:
        folders = {helper_folder(file) for file in _files(f.evidence)}
        folder = folders.pop() if len(folders) == 1 else ""
        kind = None
        marked = (f.evidence or {}).get("helper_folder")
        if not folder and isinstance(marked, str):
            # Helper code inside the repo, marked by the scan that had the files in hand.
            folder, kind = marked, (f.evidence or {}).get("helper_kind")
        if f.severity == Severity.ok or counts_anywhere(f.check_id):
            out.append(f)
        elif f.check_id == DEPENDENCY and not in_scope(f.evidence, [], dev):
            note = DEV_NOTE.format(file=finding_file(f.evidence))
            out.append(_noted(f, Severity.info, note, dev_file=True))
        elif folder and f.severity in LOWER and not f.check_id.startswith("code.secret."):
            note = HELPER_NOTE.format(folder=folder, what=helper_words(kind)[0])
            out.append(_noted(f, LOWER[f.severity], note, helper_folder=folder))
        else:
            out.append(f)
    return out
