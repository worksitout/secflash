"""GitHub workflow audit, part of the code scan: zizmor (a separate program, MIT) reads the repo's
.github/workflows files for ways into the repo, like untrusted text run as code, too much access
and unpinned actions (SF-SEC-801..899). It only reads YAML: nothing from the repo runs.

Regular top-level workflow files are copied to an empty folder and zizmor runs there, so it can't
see the repo's zizmor config, .git or a symlink out of the clone. It runs with --offline (no
network, no token in its environment), --no-config, 2 minutes and 2 GB of address space. One
issue per audit per file, line numbers in the evidence. Low-confidence results are dropped and
nothing is critical: zizmor reads the file, it doesn't prove a hole can be reached. zizmor's
quoted lines are never stored (they can hold a password). A run that failed or read only some
files closes nothing it didn't see.

zizmor runs with --no-ignores so we see everything, and judge() then reads the lines themselves:
a result the maintainer marked `# zizmor: ignore[audit]` is left out and counted (the repo can
already leave files out with .secflashignore); a package installed with an exact version, or an
install of the project's own packages, is not "unpinned"; an expression that expands only
secrets, variables and the workflow's own constants is not an injection; and a risky trigger in
a workflow that never checks out code or expands an outsider's text is left out. One that starts
another workflow we could not read stays, marked `hands_off` (confidence: plausible).
Uses: subprocess (prlimit where present, zizmor), core.codes, core.findings,
worker.jobs.code_workflow_read.
Used by: worker.jobs.code_scan.
"""

import json
import os
import re
import shutil
import subprocess  # noqa: S404 (fixed binaries and arguments, no shell)
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

from core.codes import resolve
from core.codes.repo_workflows import PREFIX
from core.findings import Category, FindingIn, Severity
from worker.jobs import code_workflow_read as read

TOOL = "zizmor"
WORKFLOWS = ".github/workflows"
TIMEOUT = 120
MAX_FILES = 100
MAX_FILE_BYTES = 512_000
MAX_LINES = 20
# Address space, not resident memory: 100 sample workflows peaked at about 24 MB, and a Rust
# runtime reserves far more than it touches.
MEMORY_CAP = 2 * 1024 * 1024 * 1024
LEVEL = {"high": Severity.medium, "medium": Severity.medium}
NOT_PARSED = "failed to parse input"
NO_INPUTS = "no inputs collected"
MAX_SPAN = 200  # lines of one location looked at for an ignore comment
_IGNORE = re.compile(r"#\s*zizmor:\s*ignore\[([^\]]*)\]")
_INSTALL = re.compile(
    r"\b(?:npm\s+(?:install|i|add)|pnpm\s+add|yarn\s+(?:global\s+)?add|pip3?\s+install"
    r"|pipx\s+install|gem\s+install|cargo\s+install|go\s+install)\b([^;&|#]*)"
)
_EXACT = re.compile(r".+(?:@v?\d+\.\d[\w.+-]*|==\d[\w.+-]*)")
TRIGGER = "dangerous-triggers"
PACKAGES = "adhoc-packages"
INJECTION = "template-injection"
# Audits about how a workflow is written, with no security effect: never a finding.
# self-repository: `uses: ./.github/workflows/x.yml` could be written with newer syntax.
STYLE_ONLY = ("self-repository",)
STYLE_REASON = "style advice, not a security problem"
NO_PR_CODE = "risky trigger, but no outside code or text is used"
OWN_PACKAGES = "installs the project's own packages"
OWN_VALUES = "expands only secrets and the workflow's own values"
HANDS_OFF = (
    " This workflow starts another workflow that was not read, so whether a pull request's "
    "code runs is not known."
)


@dataclass
class Hit:
    audit: str
    desc: str
    file: str  # repo-relative, forward slashes
    line: int  # 1-based; 0 when zizmor gave none
    severity: str
    confidence: str
    url: str = ""
    rows: tuple[int, ...] = ()  # every line of every location of the result, 1-based
    note: str = ""  # added to the summary when judge() could not settle it
    hands_off: bool = False  # a risky trigger that starts a workflow we could not read
    ignored: bool = False  # zizmor saw the maintainer's ignore comment for it


@dataclass
class WorkflowScan:
    findings: list[FindingIn] = field(default_factory=list)
    status: str = ""  # what happened, for the scanners list
    ran: bool = False  # zizmor read the files; False leaves every old issue open
    partial: bool = False  # it read some of them
    unread: set[str] = field(default_factory=set)  # workflow files left out (caps, symlinks)

    def keep_open(self, check_id: str, evidence: dict[str, Any] | None) -> bool:
        """Whether an open workflow issue this scan didn't report must stay open."""
        if not check_id.startswith(PREFIX):
            return False
        return not self.ran or self.partial or (evidence or {}).get("file") in self.unread


def collect(root: Path, dest: Path) -> tuple[int, set[str]]:
    """Copy the repo's workflow files to dest/.github/workflows: (files copied, files left out).
    Only regular files at the top of the folder: GitHub reads no others, and a symlink could
    point out of the clone."""
    source = root / WORKFLOWS
    if (root / ".github").is_symlink() or source.is_symlink() or not source.is_dir():
        return 0, set()
    copied, unread = 0, set()
    target = dest / WORKFLOWS
    for path in sorted(source.iterdir()):
        if path.suffix not in (".yml", ".yaml"):
            continue
        readable = path.is_file() and not path.is_symlink()
        if not readable or copied >= MAX_FILES or path.stat().st_size > MAX_FILE_BYTES:
            unread.add(f"{WORKFLOWS}/{path.name}")
            continue
        target.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target / path.name)
        copied += 1
    return copied, unread


def command(exe: str, cache: Path) -> list[str]:
    cmd = [
        exe,
        "--offline",
        "--no-config",
        "--no-ignores",
        "--no-progress",
        "--color=never",
        "--format=json-v1",
        "--no-exit-codes",
        "--collect=workflows",
        "--persona=regular",
        f"--cache-dir={cache}",
        ".",
    ]
    prlimit = shutil.which("prlimit")  # util-linux, in the worker image; absent on a dev laptop
    return [prlimit, f"--as={MEMORY_CAP}", "--", *cmd] if prlimit else cmd


def _env(home: Path) -> dict[str, str]:
    """A bare environment: no token can reach zizmor, so nothing can turn it online."""
    keep = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT") if k in os.environ}
    return {**keep, "HOME": str(home), "ZIZMOR_OFFLINE": "1"}


def _repo_file(raw: str) -> str:
    """zizmor's path as repo-relative with forward slashes; "" for anything outside the folder."""
    path = raw.replace("\\", "/")
    at = path.find(f"{WORKFLOWS}/")
    return path[at:] if at >= 0 else ""


def parse(raw: str) -> list[Hit]:
    """zizmor's JSON (format v1) to one hit per primary location. Rows are 0-based there."""
    hits = []
    for item in json.loads(raw or "[]"):
        det = item.get("determinations") or {}
        rows = tuple(sorted({n for loc in item.get("locations") or [] for n in _span(loc)}))
        for loc in item.get("locations") or []:
            symbolic = loc.get("symbolic") or {}
            if symbolic.get("kind") != "Primary":
                continue
            key = (symbolic.get("key") or {}).get("Local") or {}
            file = _repo_file(str(key.get("verbatim_path", "")))
            if not file:
                continue
            point = ((loc.get("concrete") or {}).get("location") or {}).get("start_point") or {}
            hits.append(
                Hit(
                    audit=str(item.get("ident", "")),
                    desc=str(item.get("desc", ""))[:200],
                    file=file,
                    line=int(point.get("row", -1)) + 1,
                    severity=str(det.get("severity", "")).lower(),
                    confidence=str(det.get("confidence", "")).lower(),
                    url=str(item.get("url", "")),
                    rows=rows,
                    ignored=bool(item.get("ignored")),
                )
            )
    return hits


def _span(loc: dict[str, Any]) -> range:
    """The 1-based lines one of a result's locations covers (cut at MAX_SPAN)."""
    where = (loc.get("concrete") or {}).get("location") or {}
    try:
        start = int((where.get("start_point") or {}).get("row", -1)) + 1
        end = int((where.get("end_point") or {}).get("row", start - 1)) + 1
    except (TypeError, ValueError):
        return range(0)
    return range(start, min(max(end, start), start + MAX_SPAN) + 1) if start > 0 else range(0)


def _parent(lines: list[str], at: int) -> int:
    """The line (1-based) of the YAML key a line sits under; 0 when it has none."""

    def indent(n: int) -> int:
        return len(lines[n - 1]) - len(lines[n - 1].lstrip())

    for n in range(at - 1, 0, -1):
        if lines[n - 1].strip() and indent(n) < indent(at):
            return n
    return 0


def _ignored(hit: Hit, lines: list[str]) -> bool:
    """The maintainer marked this result `# zizmor: ignore[audit]`: on one of its lines or on
    the key it sits under (`on:` above the trigger, `run: |` above the command)."""
    rows = set(hit.rows) | {hit.line}
    if 0 < hit.line <= len(lines):
        rows.add(_parent(lines, hit.line))
    for n in rows:
        found = _IGNORE.search(lines[n - 1]) if 0 < n <= len(lines) else None
        if found and hit.audit in {a.strip() for a in found[1].split(",")}:
            return True
    return False


def _exact_install(line: str) -> bool:
    """Every package the line installs is named with an exact version (cross-env@7.0.3)."""
    found = _INSTALL.search(line)
    names = [w for w in found[1].split() if not w.startswith("-")] if found else []
    return bool(names) and all(_EXACT.fullmatch(w) for w in names)


def _own_values(hit: Hit, text: str) -> bool:
    """Every `${{ }}` the result is about expands a value nobody outside controls: the ones on
    its own line, or, when that line holds none, on every line of the step it is in."""
    lines = text.splitlines()
    line = lines[hit.line - 1] if 0 < hit.line <= len(lines) else ""
    return read.only_safe_expansions(text, [hit.line] if "${{" in line else list(hit.rows))


def judge(hits: list[Hit], texts: dict[str, str]) -> tuple[list[Hit], dict[str, int]]:
    """zizmor's results read against the lines themselves: (the ones to report, how many were
    left out by reason). texts is each workflow file's text by repo path; a result in a file
    that isn't there is kept as it is."""
    kept: list[Hit] = []
    left_out: dict[str, int] = {}
    for h in hits:
        text = texts.get(h.file)
        lines = text.splitlines() if text is not None else []
        line = lines[h.line - 1] if 0 < h.line <= len(lines) else ""
        why = ""
        if h.audit in STYLE_ONLY:
            why = STYLE_REASON
        elif h.ignored or (text is not None and _ignored(h, lines)):
            why = "marked ignore in the file"
        elif h.audit == PACKAGES and _exact_install(line):
            why = "installed with an exact version"
        elif h.audit == PACKAGES and read.installs_own(line):
            why = OWN_PACKAGES
        elif h.audit == INJECTION and text is not None and _own_values(h, text):
            why = OWN_VALUES
        elif h.audit == TRIGGER and text is not None:
            reach = read.pr_reach(h.file, texts)
            if reach == read.NO_CODE:
                why = NO_PR_CODE
            elif reach == read.HANDS_OFF:
                h.hands_off, h.note = True, HANDS_OFF
        if why:
            left_out[why] = left_out.get(why, 0) + 1
            continue
        kept.append(h)
    return kept, left_out


def _fix(check_id: str, url: str) -> str:
    preset = resolve(check_id, "code").preset
    return " ".join(preset.steps) if preset else f"zizmor explains this one: {url}"


def _finding(audit: str, file: str, hits: list[Hit], repo: str, sha: str) -> FindingIn:
    check_id = PREFIX + audit
    lines = sorted({h.line for h in hits if h.line})
    first = lines[0] if lines else 0
    worst = Severity.medium if any(h.severity in LEVEL for h in hits) else Severity.info
    blob = f"https://github.com/{repo}/blob/{sha}/{quote(file)}"
    places = len(lines) or len(hits)
    where = f"{file}:{first}" if first else file
    name = resolve(check_id, "code").name
    return FindingIn(
        check_id=check_id,
        category=Category.code,
        severity=worst,
        title=f"{name} in {where}" + (f" ({places} places)" if places > 1 else ""),
        # The line numbers live in the evidence, so the issue keeps its identity when lines move.
        location=f"{repo}/{file}#{audit}",
        summary=f"{hits[0].desc}. Found by zizmor ({audit}) on "
        f"line{'s' if len(lines) > 1 else ''} {', '.join(map(str, lines[:MAX_LINES])) or '?'}."
        + next((h.note for h in hits if h.note), ""),
        evidence={
            "tool": TOOL,
            "rule": audit,
            "file": file,
            "line": first or None,
            "lines": lines[:MAX_LINES],
            "places": places,
            "commit": sha[:12],
            "link": f"{blob}#L{first}" if first else blob,
            "links": [f"{blob}#L{n}" for n in lines[:5]],
            "rule_url": hits[0].url,
            **({"hands_off": True} if any(h.hands_off for h in hits) else {}),
        },
        fix=_fix(check_id, hits[0].url),
    )


def to_findings(hits: list[Hit], repo: str, sha: str) -> list[FindingIn]:
    """One finding per audit per file. A guess zizmor itself isn't sure of is dropped."""
    groups: dict[tuple[str, str], list[Hit]] = {}
    for h in hits:
        if h.confidence != "low":
            groups.setdefault((h.audit, h.file), []).append(h)
    return [_finding(a, f, found, repo, sha) for (a, f), found in sorted(groups.items())]


def _passed(repo: str) -> FindingIn:
    return FindingIn(
        check_id=f"{PREFIX}none",
        category=Category.code,
        severity=Severity.ok,
        title="No risky GitHub workflow settings found",
        location=repo,
    )


def _texts(box: Path) -> dict[str, str]:
    """The copied workflow files' text by repo path."""
    folder = box / WORKFLOWS
    return {
        f"{WORKFLOWS}/{path.name}": path.read_text(encoding="utf-8", errors="replace")
        for path in (sorted(folder.iterdir()) if folder.is_dir() else [])
        if path.is_file()
    }


def scan(root: Path, repo: str, sha: str, work: Path) -> WorkflowScan:
    """Audit the repo's workflow files. A tool that is missing or fails is reported, and its old
    issues stay open. Timeouts count as failing."""
    box = work / "workflows"
    box.mkdir()
    copied, unread = collect(root, box)
    if not copied:
        state = "no workflow files" if not unread else f"{len(unread)} files left out"
        return WorkflowScan(status=state, ran=not unread, unread=unread)
    exe = shutil.which(TOOL)
    if exe is None:
        return WorkflowScan(status="not installed", unread=unread)
    try:
        proc = subprocess.run(  # noqa: S603
            command(exe, box / "cache"),
            cwd=box,
            env=_env(box),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return WorkflowScan(status=f"failed: over {TIMEOUT} seconds", unread=unread)
    if NO_INPUTS in proc.stderr:
        return WorkflowScan(status="no workflow it could read", unread=unread)
    if proc.returncode != 0:
        err = proc.stderr.strip()[-200:]
        return WorkflowScan(status=f"failed: exit {proc.returncode}: {err}", unread=unread)
    try:
        hits, left_out = judge(parse(proc.stdout), _texts(box))
        found = to_findings(hits, repo, sha)
    except (ValueError, TypeError, AttributeError) as exc:
        return WorkflowScan(status=f"unreadable output: {str(exc)[:200]}", unread=unread)
    partial = NOT_PARSED in proc.stderr
    status = f"ran: {copied} files, {len(found)} found" + (", some unreadable" if partial else "")
    if left_out:
        status += "; left out: " + ", ".join(f"{n} {r}" for r, n in sorted(left_out.items()))
    # Style advice left out hides nothing: the workflows can still pass.
    if not found and not partial and not unread and not set(left_out) - {STYLE_REASON}:
        found = [_passed(repo)]
    return WorkflowScan(found, status, ran=True, partial=partial, unread=unread)
