"""Mobile app checks for the code scan (SF-SEC-728 to 734, 743 to 749, 757, 785 to 792, 724 for a
service_role key in app code, and the Store rules 901 to 906). It first looks for a mobile project
in the clone (Expo, React Native, Flutter, Capacitor, Ionic, native iOS or Android, in a subfolder
too); a repo with none gets nothing from here. Then, per project, secrets built into the app,
Google keys in config, tokens in plain storage, plain http, debug settings, web views and
over-the-air updates; for Android what the manifest says (backups, parts open to other apps) and
what the Java and Kotlin source does (secrets in the log, files open to every app, SQL joined
from text, web views that read files, keys written in the code) and its native C library
(text from Java copied into a fixed-size buffer, a secret compared with what comes in); for iOS
what the Swift and Objective-C source does (the same kinds, and the Keychain, certificate
checks, weak crypto and random numbers, links into the app, the clipboard, unarchiving, Face ID);
and store readiness (account deletion, Sign in with Apple, permission texts, privacy manifest,
tracking prompt, Android target level), which is not security: category "store", severity info,
no score takes points for it. Files are only read as text, never run. One issue per kind per file,
lines in the evidence; only names are stored, never key values or code. A file it couldn't read
keeps its old issues open; the store rules that rest on something being absent are not reported
while any file was left out.
Uses: worker.jobs.code_mobile.*, worker.jobs.code_rules (Place, browserkeys), core.codes,
core.findings, core.secret_places. Used by: worker.jobs.code_text (the code scan and the build
check), worker.jobs.build.decompile (android_source).
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

from core.codes import resolve
from core.codes.repo_mobile import PREFIX as MOBILE_PREFIX
from core.codes.repo_store import PREFIX as STORE_PREFIX
from core.findings import SEVERITY_RANK, Category, FindingIn
from core.secret_places import places as key_places
from worker.jobs.code_mobile import (
    android_code,
    android_manifest,
    android_native,
    appconfig,
    files,
    ios_code,
    project,
    secrets,
    storage,
    store_account,
    store_android,
    store_ios,
    texts,
    transport,
    webview,
)
from worker.jobs.code_rules.model import Place

MAX_LINES = 20
MAX_LISTED = 20
STORE_KINDS = frozenset(texts.REFERENCE)
# Absence rules: they say something is missing, so they need every file read.
ABSENCE_KINDS = STORE_KINDS - {"target_sdk"}
SHARED = {"service_key_client": "code.rule."}  # SF-SEC-724, the existing rule's own check_id


@dataclass
class MobileScan:
    findings: list[FindingIn] = field(default_factory=list)
    status: str = ""
    unread: set[str] = field(default_factory=set)
    stack: list[dict[str, str]] = field(default_factory=list)  # for the Inventory tech stack
    # Source files the iOS rules read, per language as the pattern scan names them
    # ("Swift", "C/C++" for .h) and "Objective-C": the code scan stops naming them as not read.
    languages: dict[str, int] = field(default_factory=dict)

    def keep_open(self, check_id: str, evidence: dict[str, Any] | None) -> bool:
        """Whether an open mobile issue this scan didn't report must stay open."""
        if (
            check_id.startswith(STORE_PREFIX)
            and check_id.removeprefix(STORE_PREFIX) in ABSENCE_KINDS
        ):
            return bool(self.unread)
        mine = (
            check_id.startswith((MOBILE_PREFIX, STORE_PREFIX))
            or check_id == "code.rule.service_key_client"
        )
        return mine and (evidence or {}).get("file") in self.unread


def _check_id(kind: str) -> str:
    if kind in STORE_KINDS:
        return STORE_PREFIX + kind
    return SHARED.get(kind, MOBILE_PREFIX) + kind


def _finding(
    kind: str, file: str, places: list[Place], repo: str, sha: str, proj: project.Project
) -> FindingIn:
    check_id = _check_id(kind)
    code = resolve(check_id, "code")
    lines = sorted({p.line for p in places if p.line})
    first = lines[0] if lines else 0
    what = list(dict.fromkeys(p.what for p in places))
    blob = f"https://github.com/{repo}/blob/{sha}/{quote(file)}"
    worst = max((p.severity for p in places), key=lambda s: SEVERITY_RANK[s])
    evidence: dict[str, Any] = {
        "file": file,
        "line": first or None,
        "lines": lines[:MAX_LINES],
        "places": len(what),
        "found": what[:MAX_LISTED],
        "commit": sha[:12],
        "link": f"{blob}#L{first}" if first else blob,
        "framework": proj.framework,
    }
    if kind in texts.REFERENCE:
        evidence["reference"] = texts.REFERENCE[kind]
    return FindingIn(
        check_id=check_id,
        category=Category.store if kind in STORE_KINDS else Category.code,
        severity=worst,
        title=f"{code.name}: {file}" + (f" ({len(what)} places)" if len(what) > 1 else ""),
        location=f"{repo}/{file}#{kind}",
        summary=texts.SUMMARY[kind].format(what="; ".join(what[:MAX_LISTED])),
        evidence=evidence,
        fix=" ".join(code.preset.steps) if code.preset else "",
    )


def _places(repo: files.Repo, proj: project.Project, read: dict[str, int]) -> list[Place]:
    out: list[Place] = []
    for rule in (secrets, appconfig, storage, transport, webview, android_manifest):
        out += rule.check(repo, proj)
    out += android_code.check(repo, proj)
    out += android_native.check(repo, proj)
    out += ios_code.check(repo, proj, read)
    for rule in (store_account, store_ios, store_android):
        out += rule.check(repo, proj)
    return out


def android_source(places: list[Place], repo_name: str, sha: str) -> list[FindingIn]:
    """Findings for places the Android source rules (android_code.check_text) found in Java
    source that sits in no project folder: the source made from an uploaded build
    (worker.jobs.build.decompile). The same grouping, words and codes as for a repo."""
    proj = project.Project("", "Android", "AndroidManifest.xml", ios=False, android=True)
    grouped: dict[tuple[str, str], list[Place]] = {}
    for p in places:
        grouped.setdefault((p.kind, p.file), []).append(p)
    return [
        _finding(kind, file, found, repo_name, sha, proj)
        for (kind, file), found in sorted(grouped.items())
    ]


def scan(
    root: Path,
    repo_name: str,
    sha: str,
    include: list[str],
    exclude: list[str],
    already: list[FindingIn] | None = None,
) -> MobileScan:
    """`already` are findings other scanners made in this run: a secret gitleaks reported on the
    same line, or a service_role issue the web rule filed for the same file, is not repeated."""
    out = MobileScan()
    repo = files.walk(root, include, exclude)
    projects = project.detect(repo)
    if not projects:
        out.status = "ran: no mobile project found"
        return out
    out.stack = [{"framework": p.framework, "path": p.root or "."} for p in projects]
    leaked = {
        (p.get("file"), p.get("line"))
        for f in already or []
        if f.check_id.startswith("code.secret.") and f.evidence
        for p in key_places(f.evidence)  # a key in several places is one finding
    }
    taken = {(f.check_id, f.location) for f in already or []}
    grouped: dict[tuple[str, str], tuple[project.Project, list[Place]]] = {}
    for proj in projects:
        for p in _places(repo, proj, out.languages):
            if (p.file, p.line) in leaked:
                continue
            grouped.setdefault((p.kind, p.file), (proj, []))[1].append(p)
    out.unread = repo.unread
    for (kind, file), (proj, places) in sorted(grouped.items()):
        if kind in ABSENCE_KINDS and out.unread:
            continue
        finding = _finding(kind, file, places, repo_name, sha, proj)
        if (finding.check_id, finding.location) not in taken:
            out.findings.append(finding)
    names = ", ".join(f"{p.framework} ({p.root or '.'})" for p in projects)
    unread = f", {len(out.unread)} not readable" if out.unread else ""
    langs = [f"{out.languages[n]:,} {n}" for n in ("Swift", "Objective-C") if out.languages.get(n)]
    source = f", read {' and '.join(langs)} files" if langs else ""
    out.status = f"ran: {names}{source}{unread}, {len(out.findings)} found"
    return out
