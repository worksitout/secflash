"""CI pipelines beyond GitHub, part of the code scan: poutine (BoostSecurity, Apache-2.0, a
separate program) reads GitLab CI, Azure Pipelines and Tekton files for outside text run as code,
outside code built with the pipeline's secrets, debug logging, and scripts downloaded and run
unchecked (SF-SEC-808 to 811, 898 for a rule not filed yet). GitHub workflows stay zizmor's
(worker.jobs.code_workflows): poutine never sees .github/ or action.yml files, so nothing is
reported twice.

The repo's YAML files (regular files only, no symlinks, size and count capped) are copied to an
empty folder and poutine reads that copy with `analyze_local`. poutine reads Azure Pipelines only
from files named like azure-pipelines.yml, so a YAML file shaped like an Azure pipeline under
another name (PowerShell's .vsts-ci/*.yml) gets a second copy with a name poutine reads, and its
findings are put back on the real file. Such a file with no trigger or pr of its own is a template:
the pipeline that includes it decides when it runs, so poutine's "runs pull request code" rule,
which reads a missing pr as "pull requests on", is not kept for it. poutine runs with no token,
no version check, our own empty config (so a .poutine.yml in the repo can't add rules), a bare
environment and 2 minutes.
Nothing in the files runs. poutine's quoted commands are never stored (they can hold a password);
the variable names and tool names it names are. One issue per rule per file, lines in the
evidence. A run that failed closes nothing.
Uses: subprocess (poutine), core.codes, core.findings, core.repo_scope, worker.jobs.repo_scan.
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
from core.codes.repo_workflows import PIPELINE_PREFIX
from core.findings import Category, FindingIn, Severity
from core.repo_scope import path_in_scope
from worker.jobs.repo_scan import SKIP_DIRS, storable

TOOL = "poutine"
TIMEOUT = 120
MAX_FILES = 500
MAX_FILE_BYTES = 512_000
MAX_TOTAL_BYTES = 20_000_000
MAX_LINES = 20
# GitHub's own files: zizmor reads the workflows, and poutine's GitHub-only rules would repeat it.
GITHUB_ONLY = (".github/",)
GITHUB_NAMES = {"action.yml", "action.yaml"}
# What poutine reads in a copy: GitLab CI (with its local includes), Azure Pipelines, Tekton.
PIPELINE_HINTS = ("gitlab-ci", "azure-pipelines", ".tekton/")
# An Azure pipeline under another name: top-level steps, jobs or stages, and something only Azure
# writes (a top-level trigger, pr, pool, resources or extends; a `- task:`, `- script:`, `- pwsh:`
# step; a vmImage). Not a GitHub workflow (`on:`, `runs-on:`) or a Kubernetes file.
AZURE_ALIAS = ".secflash-azure-pipelines.yml"  # the second copy's added ending
TEMPLATE_ALIAS = ".secflash-azure-pipelines-template.yml"  # the same, for a template
_TRIGGERS = re.compile(r"^(?:trigger|pr)\s*:", re.M)
# Rules that depend on the file's own triggers: not kept for a template.
TRIGGER_RULES = {"untrusted_checkout_exec"}
_AZURE_TOP = re.compile(r"^(?:steps|jobs|stages)\s*:", re.M)
_AZURE_MARK = re.compile(
    r"^(?:trigger|pr|pool|resources|extends)\s*:"
    r"|^\s*-\s*(?:task|script|pwsh|powershell|bash|checkout)\s*:|^\s*vmImage\s*:",
    re.M,
)
_NOT_AZURE = re.compile(r"""^(?:apiVersion|kind|on|"on"|'on')\s*:|^\s*runs-on\s*:""", re.M)
_VARIABLE = re.compile(r"\b[A-Za-z_][\w.]{2,59}\b")  # a CI variable name, like CI_DEBUG_TRACE
LEVEL = {"error": Severity.medium, "warning": Severity.medium, "note": Severity.info}
WHAT = {
    "injection": "Outside text ({names}) is pasted into a script the pipeline runs",
    "untrusted_checkout_exec": "The pipeline runs {names} on code from a pull request",
    "debug_enabled": "Debug logging is switched on ({names})",
    "unverified_script_exec": "A script is downloaded and run without a check",
}


@dataclass
class PipelineScan:
    findings: list[FindingIn] = field(default_factory=list)
    status: str = ""
    ran: bool = False  # poutine read the files; False leaves every old issue open
    unread: set[str] = field(default_factory=set)

    def keep_open(self, check_id: str, evidence: dict[str, Any] | None) -> bool:
        if not check_id.startswith(PIPELINE_PREFIX):
            return False
        return not self.ran or (evidence or {}).get("file") in self.unread


def _github(rel: str) -> bool:
    return rel.startswith(GITHUB_ONLY) or rel.rsplit("/", 1)[-1] in GITHUB_NAMES


def azure_shaped(text: str) -> bool:
    """A YAML file that reads like an Azure pipeline (or a steps template of one)."""
    return bool(_AZURE_TOP.search(text) and _AZURE_MARK.search(text)) and not _NOT_AZURE.search(
        text
    )


def _azure_alias(rel: str, path: Path) -> str | None:
    """The second copy's path for an Azure pipeline poutine wouldn't read under its own name."""
    low = rel.lower()
    if any(h in low for h in PIPELINE_HINTS):
        return None
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    if not azure_shaped(text):
        return None
    return rel + (AZURE_ALIAS if _TRIGGERS.search(text) else TEMPLATE_ALIAS)


def collect(root: Path, dest: Path, include: list[str], exclude: list[str]) -> tuple[int, set[str]]:
    """Copy the repo's YAML files (not GitHub's) to dest, keeping their paths: (pipeline files
    among them, files left out). All YAML goes, as a GitLab file can include any of them."""
    pipelines, total, copied, left = 0, 0, 0, set()
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            path = Path(folder) / name
            rel = path.relative_to(root).as_posix()
            if path.suffix.lower() not in (".yml", ".yaml") or _github(rel) or not storable(rel):
                continue
            if name in (".poutine.yml", ".poutine.yaml") or path.is_symlink():
                continue
            if not path.is_file() or not path_in_scope(rel, include, exclude):
                continue
            size = path.stat().st_size
            alias = _azure_alias(rel, path) if size <= MAX_FILE_BYTES else None
            pipeline = alias is not None or any(h in rel.lower() for h in PIPELINE_HINTS)
            if size > MAX_FILE_BYTES or copied >= MAX_FILES or total + size > MAX_TOTAL_BYTES:
                if pipeline:
                    left.add(rel)
                continue
            for name_as in (rel, alias) if alias else (rel,):
                target = dest / name_as
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, target)
            copied, total, pipelines = copied + 1, total + size, pipelines + pipeline
    return pipelines, left


def command(exe: str, config: Path) -> list[str]:
    return [
        exe, "analyze_local", "repo", "--format", "json", "--disable-version-check",
        "--config", str(config),
    ]  # fmt: skip


def _env(home: Path) -> dict[str, str]:
    """A bare environment: no GitHub or GitLab token can reach poutine."""
    keep = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT") if k in os.environ}
    return {**keep, "HOME": str(home), "POUTINE_DISABLE_VERSION_CHECK": "1"}


@dataclass
class Hit:
    rule: str
    file: str
    line: int
    names: tuple[str, ...] = ()  # variable or tool names poutine pointed at; never commands


def parse(raw: str) -> tuple[list[Hit], dict[str, str]]:
    """poutine's JSON to hits outside GitHub's files, and each rule's level."""
    data = json.loads(raw or "{}")
    levels = {k: str((v or {}).get("level", "")) for k, v in (data.get("rules") or {}).items()}
    hits = []
    for item in data.get("findings") or []:
        meta = item.get("meta") or {}
        file = str(meta.get("path", "")).replace("\\", "/").lstrip("/")
        rule = str(item.get("rule_id", ""))
        if file.endswith(TEMPLATE_ALIAS) and rule in TRIGGER_RULES:
            continue  # a template's triggers are its parent's
        file = file.removesuffix(TEMPLATE_ALIAS).removesuffix(AZURE_ALIAS)
        if not file or _github(file):
            continue
        names: list[str] = [str(s) for s in meta.get("injection_sources") or []]
        if meta.get("lotp_tool"):
            names.append(str(meta["lotp_tool"]))
        if rule == "debug_enabled" and meta.get("details"):
            names += _VARIABLE.findall(str(meta["details"]))
        hits.append(Hit(rule, file, int(meta.get("line") or 0), tuple(names)))
    return hits, levels


def _finding(rule: str, file: str, hits: list[Hit], level: str, repo: str, sha: str) -> FindingIn:
    check_id = PIPELINE_PREFIX + rule
    code = resolve(check_id, "code")
    lines = sorted({h.line for h in hits if h.line})
    first = lines[0] if lines else 0
    names = sorted({n[:80] for h in hits for n in h.names})
    blob = f"https://github.com/{repo}/blob/{sha}/{quote(file)}"
    where = f"{file}:{first}" if first else file
    what = WHAT.get(rule, f"poutine's rule {rule} matched").format(names=", ".join(names) or "?")
    on = f" on line{'s' if len(lines) > 1 else ''} {', '.join(map(str, lines[:MAX_LINES]))}"
    return FindingIn(
        check_id=check_id,
        category=Category.code,
        severity=LEVEL.get(level, Severity.info),
        title=f"{code.name} in {where}" + (f" ({len(lines)} places)" if len(lines) > 1 else ""),
        location=f"{repo}/{file}#{rule}",
        summary=f"{what}{on if lines else ''}. Found by poutine ({rule}).",
        evidence={
            "tool": TOOL,
            "rule": rule,
            "file": file,
            "line": first or None,
            "lines": lines[:MAX_LINES],
            "names": names[:20],
            "commit": sha[:12],
            "link": f"{blob}#L{first}" if first else blob,
        },
        fix=" ".join(code.preset.steps) if code.preset and not code.catch_all else "",
    )


def to_findings(hits: list[Hit], levels: dict[str, str], repo: str, sha: str) -> list[FindingIn]:
    groups: dict[tuple[str, str], list[Hit]] = {}
    for h in hits:
        groups.setdefault((h.rule, h.file), []).append(h)
    return [
        _finding(rule, file, found, levels.get(rule, ""), repo, sha)
        for (rule, file), found in sorted(groups.items())
    ]


def scan(
    root: Path, repo: str, sha: str, include: list[str], exclude: list[str], work: Path
) -> PipelineScan:
    box = work / "pipelines"
    (box / "repo").mkdir(parents=True)
    pipelines, left = collect(root, box / "repo", include, exclude)
    if not pipelines:
        state = "no pipeline files" if not left else f"{len(left)} files left out"
        return PipelineScan(status=state, ran=not left, unread=left)
    exe = shutil.which(TOOL)
    if exe is None:
        return PipelineScan(status="not installed", unread=left)
    config = box / "poutine.yml"
    config.write_text("{}\n", encoding="utf-8")
    try:
        proc = subprocess.run(  # noqa: S603
            command(exe, config),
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
        return PipelineScan(status=f"failed: over {TIMEOUT} seconds", unread=left)
    if proc.returncode != 0:
        err = proc.stderr.strip()[-200:]
        return PipelineScan(status=f"failed: exit {proc.returncode}: {err}", unread=left)
    try:
        hits, levels = parse(proc.stdout)
        found = to_findings(hits, levels, repo, sha)
    except (ValueError, TypeError, AttributeError) as exc:
        return PipelineScan(status=f"unreadable output: {str(exc)[:200]}", unread=left)
    status = f"ran: {pipelines} pipeline files, {len(found)} found"
    return PipelineScan(found, status, ran=True, unread=left)
