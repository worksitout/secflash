"""Running the pattern scanners on a cloned repo: pick the in-scope source files per language
(files.py, with caps), then Bandit (Python), ESLint with our fixed config (JS/TS and the script
blocks of Vue and Svelte files) and gosec (Go), each as a separate program with fixed arguments;
and our own line rules (own.py), which run in this process on the text of the same languages, of
Java and Kotlin, and of ERB, Haml, Slim, Blade and Twig views. Opengrep with our own rules runs in
opengrep_run.py, on the shared Hit and RunOut types and caps kept here.
Nothing from the repo is run: no installs, no build, no repo config. Each runner returns its hits
and the files it couldn't read; None means the tool isn't installed.
Uses: subprocess, core.repo_scope, .files, .flow, .own.
Used by: worker.jobs.code_patterns, worker.jobs.code_patterns.opengrep_run.
"""

import json
import os
import re
import shutil
import subprocess  # noqa: S404 (fixed binaries and arguments, no shell)
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from core.repo_scope import path_in_scope
from worker.jobs.code_patterns import own
from worker.jobs.code_patterns.files import (
    LANGS,
    head_of,
    inside,
    language,
    minified,
    other_language,
    script_language,
    vendored,
    vendored_c,
    view_file,
    walk,
)
from worker.jobs.code_patterns.flow import Flow

TIMEOUT = 600
# Per language; the rest are listed as not looked at. Every tool gets the files in chunks (CHUNK,
# OPENGREP_CHUNK), so memory does not grow with the count: measured on a 3.8 GB server, 3,000
# JS/TS files peaked at 374 MB (ESLint) and 186 MB (Opengrep) in about 60 s and 30 s. Time does
# grow: 6,000 is about two and one minute, well inside Opengrep's budget and the job's 30 min.
MAX_FILES = 6000
MAX_FILE_BYTES = 512_000
MAX_GO_MODULES = 10
MAX_SETTINGS_FILES = 200  # YAML settings files handed to our own rules
CHUNK = 300  # files or package folders per command line
INFRA = Path(__file__).resolve().parents[3] / "infra" / "code-patterns"
BANDIT_INI = INFRA / "bandit.ini"


@dataclass
class Hit:
    tool: str
    rule: str
    file: str  # repo-relative, forward slashes
    line: int
    severity: str = ""  # the tool's own (Bandit, gosec); "" for ESLint
    confidence: str = ""
    flow: Flow | None = None  # Opengrep: the path of the data to this line, as locations


@dataclass
class RunOut:
    hits: list[Hit] = field(default_factory=list)
    # Files the tool couldn't read (parse or load errors): their old issues stay open.
    unread: set[str] = field(default_factory=set)
    peak_mb: int = 0  # Opengrep: the highest memory use seen in one run
    seconds: float = 0.0  # Opengrep: all its runs together
    stopped: str = ""  # Opengrep: why some files weren't read ("memory cap", "time cap")
    errors: dict[str, int] = field(default_factory=dict)  # Opengrep: error kinds, counted
    parsed: int = 0  # Opengrep: files handed to it; no rule can fire in the others
    # Opengrep: why following data across files was given up part-way ("memory cap", "time cap",
    # "left out"); "" when every run followed it, or when it is switched off altogether.
    narrowed: str = ""


@dataclass
class Collected:
    files: dict[str, list[str]] = field(default_factory=lambda: {k: [] for k in LANGS})
    # Source files we didn't scan (over the caps, too big, minified): their old issues stay open.
    skipped: set[str] = field(default_factory=set)
    # Per language, how many in-scope files the MAX_FILES cap cut off (the rest were looked at).
    cut: dict[str, int] = field(default_factory=dict)
    # Third-party library builds: not our code to judge, so not scanned and nothing kept open.
    vendored: set[str] = field(default_factory=set)
    # In-scope files per language no pattern tool reads (files.OTHER_LANGS): named as not checked.
    uncovered: dict[str, int] = field(default_factory=dict)
    # Settings files our own rules read: Symfony's config/packages/*.yaml, a committed .env,
    # nginx and Apache files.
    config: list[str] = field(default_factory=list)
    # ERB, Haml, Slim, Blade and Twig views: only our own rules read them, for output that
    # skips escaping.
    views: list[str] = field(default_factory=list)


def collect(
    root: Path, include: list[str], exclude: list[str], only: Iterable[str] | None = None
) -> Collected:
    """In-scope source files per language, with the caps. only: look at these repo-relative files
    and no others (a change review's changed files) instead of walking the repo; the same scope,
    caps and symlink rules apply to them."""
    out = Collected()
    if only is None:
        names: Iterable[str] = walk(root, exclude)
    else:
        names = sorted(rel for rel in set(only) if inside(root, rel))
    for rel in names:
        lang = language(rel) or script_language(root, rel)
        if lang is None and view_file(rel) and path_in_scope(rel, include, exclude):
            path = root / rel
            if path.is_symlink() or not path.is_file():
                continue
            if path.stat().st_size > MAX_FILE_BYTES or len(out.views) >= MAX_FILES:
                out.skipped.add(rel)
            else:
                out.views.append(rel)
            continue
        if lang is None or not path_in_scope(rel, include, exclude):
            other = None if lang else other_language(rel)
            if other and path_in_scope(rel, include, exclude):
                out.uncovered[other] = out.uncovered.get(other, 0) + 1
            settings = lang is None and len(out.config) < MAX_SETTINGS_FILES
            if settings and _settings_file(root, rel) and path_in_scope(rel, include, exclude):
                out.config.append(rel)
            continue
        path = root / rel
        if path.is_symlink() or not path.is_file():
            continue
        files = out.files[lang]
        head = head_of(path)
        if path.stat().st_size > MAX_FILE_BYTES or minified(head):
            out.skipped.add(rel)
            continue
        if (lang == "js" and vendored(head, rel)) or (lang == "c" and vendored_c(rel)):
            out.vendored.add(rel)
            continue
        if len(files) >= MAX_FILES:
            out.skipped.add(rel)
            out.cut[lang] = out.cut.get(lang, 0) + 1
            continue
        files.append(rel)
    return out


_ENV_FILE = re.compile(r"(?:^|/)\.env(?:\.(?:prod|production|staging))?$")
_SERVER_CONF = re.compile(
    r"(?:^|/)(?:\.htaccess|nginx\.conf|[^/]*nginx[^/]*/[^/]+\.conf)$|\.nginx$"
)


def _settings_file(root: Path, rel: str) -> bool:
    """A settings file small enough to read that a rule of ours is made for: Symfony's
    (config/packages/framework.yaml...), a committed .env (not an example of one), an nginx or
    Apache file."""
    yaml = rel.endswith((".yaml", ".yml")) and "config/" in rel
    other = _ENV_FILE.search(rel) or _SERVER_CONF.search(rel.lower())
    if len(rel) > 300 or not (yaml or other):
        return False
    path = root / rel
    return not path.is_symlink() and path.is_file() and path.stat().st_size <= MAX_FILE_BYTES


def run_own(root: Path, files: list[str], config: Iterable[str] = ()) -> RunOut:
    """Our own line rules, in this process: nothing to install, and nothing of the repo runs."""
    found, unread, stopped = own.run(root, files, config)
    hits = [Hit(own.TOOL, f.rule, rel, f.line, flow=own.flow_of(rel, f)) for rel, f in found]
    return RunOut(hits=hits, unread=unread, stopped="time cap" if stopped else "")


def _exec(
    cmd: list[str], cwd: Path, env: dict[str, str] | None = None, ok: tuple[int, ...] = (0,)
) -> str:
    proc = subprocess.run(  # noqa: S603
        cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=TIMEOUT, check=False
    )
    if proc.returncode not in ok:
        name = Path(cmd[0]).stem
        raise RuntimeError(f"{name} exited {proc.returncode}: {proc.stderr.strip()[-300:]}")
    return proc.stdout


def _rel(path: str, root: Path) -> str:
    """A tool's file path as repo-relative with forward slashes (tools on Windows mix both)."""
    p = Path(path.replace("\\", "/"))
    if p.is_absolute():
        base = root.resolve()
        p = p.resolve()
        p = p.relative_to(base) if p.is_relative_to(base) else p
    return p.as_posix()


def _chunks(items: list[str], size: int = CHUNK) -> list[list[str]]:
    return [items[i : i + size] for i in range(0, len(items), size)]


# --- Bandit ----------------------------------------------------------------------------------


def run_bandit(root: Path, files: list[str], tests: list[str]) -> RunOut | None:
    exe = shutil.which("bandit")
    if exe is None:
        return None
    out = RunOut()
    for chunk in _chunks(files):
        # --ini: our own (empty) settings, so a .bandit file in the repo can't skip checks.
        cmd = [exe, "-f", "json", "-q", "--ini", str(BANDIT_INI), "-t", ",".join(tests), *chunk]
        report = json.loads(_exec(cmd, root, ok=(0, 1)) or "{}")
        out.unread |= {_rel(e["filename"], root) for e in report.get("errors") or []}
        for r in report.get("results") or []:
            out.hits.append(
                Hit(
                    "bandit",
                    r["test_id"],
                    _rel(r["filename"], root),
                    int(r.get("line_number") or 0),
                    str(r.get("issue_severity", "")),
                    str(r.get("issue_confidence", "")),
                )
            )
    return out


# --- ESLint ----------------------------------------------------------------------------------


def eslint_runner() -> Path | None:
    """run-eslint.mjs next to its installed node_modules: the worker image's copy, or the
    repo's own after `npm ci` in infra/code-patterns/eslint (dev and CI)."""
    for cand in (
        os.environ.get("SECFLASH_ESLINT_RUNNER", ""),
        "/opt/secflash-eslint/run-eslint.mjs",
        str(INFRA / "eslint" / "run-eslint.mjs"),
    ):
        if cand and Path(cand).is_file() and (Path(cand).parent / "node_modules").is_dir():
            return Path(cand)
    return None


def run_eslint(root: Path, files: list[str], work: Path) -> RunOut | None:
    node = shutil.which("node")
    runner = eslint_runner()
    if node is None or runner is None:
        return None
    out = RunOut()
    env = {**os.environ, "NODE_OPTIONS": "--max-old-space-size=1024"}
    for i, chunk in enumerate(_chunks(files)):
        listing = work / f"eslint-files-{i}.json"
        listing.write_text(json.dumps(chunk), encoding="utf-8")
        results = json.loads(_exec([node, str(runner), str(root), str(listing)], root, env) or "[]")
        for result in results:
            file = _rel(result["file"], root)
            for m in result.get("messages") or []:
                rule = m.get("rule")
                if not rule:
                    out.unread.add(file)  # a parse error: never a finding
                    continue
                # detect-child-process also reports a bare require("child_process"): not a hole.
                if rule == "security/detect-child-process" and "exec()" not in m.get("message", ""):
                    continue
                out.hits.append(Hit("eslint", rule, file, int(m.get("line") or 0)))
    return out


# --- gosec -----------------------------------------------------------------------------------


def _go_env(work: Path, vendored: bool, cache: Path | None = None) -> dict[str, str]:
    """Offline, local toolchain only, no cgo: loading packages never fetches or runs anything.
    The build cache (type data of the standard library, which takes a minute to make) can be
    kept between scans; Go trims entries it hasn't used for days on its own."""
    return {
        **os.environ,
        "GOTOOLCHAIN": "local",
        "GOPROXY": "off",
        "GOSUMDB": "off",
        "GOVCS": "*:off",
        "GOWORK": "off",
        "GOENV": "off",
        "CGO_ENABLED": "0",
        "GOFLAGS": "-mod=vendor" if vendored else "-mod=mod",
        "GOCACHE": str(cache or work / "gocache"),
        "GOPATH": str(work / "gopath"),
        "GOMODCACHE": str(work / "gopath" / "mod"),
        "GOMEMLIMIT": "1024MiB",
    }


def go_modules(root: Path, files: list[str]) -> tuple[dict[str, list[str]], list[str]]:
    """Package folders (relative to their module) grouped by module root (the nearest go.mod),
    and the files that are in no module."""
    modules: dict[str, set[str]] = {}
    orphans: list[str] = []
    for rel in files:
        parts = rel.split("/")[:-1]
        for i in range(len(parts), -1, -1):
            mod = "/".join(parts[:i])
            if (root / mod / "go.mod").is_file():
                pkg = "/".join(parts[i:])
                modules.setdefault(mod, set()).add("./" + pkg if pkg else ".")
                break
        else:
            orphans.append(rel)
    return {m: sorted(p) for m, p in sorted(modules.items())}, orphans


def _in_module(rel: str, mod: str) -> bool:
    return not mod or rel.startswith(mod + "/")


def run_gosec(
    root: Path, files: list[str], rules: list[str], work: Path, cache: Path | None = None
) -> RunOut | None:
    """Offline, packages from outside modules can't be loaded: gosec still checks the repo's
    own code, from its syntax where types are missing. A module where it read no file at all
    (say its go.mod wants a newer Go) counts as not read."""
    exe, go = shutil.which("gosec"), shutil.which("go")
    if exe is None or go is None:
        return None
    modules, orphans = go_modules(root, files)
    out = RunOut(unread=set(orphans))
    for mod in list(modules)[MAX_GO_MODULES:]:
        out.unread |= {f for f in files if _in_module(f, mod)}
        del modules[mod]
    for mod, pkgs in modules.items():
        mod_dir = root / mod if mod else root
        env = _go_env(work, (mod_dir / "vendor" / "modules.txt").is_file(), cache)
        read = 0
        for chunk in _chunks(pkgs):
            cmd = [exe, "-fmt=json", "-no-fail", f"-include={','.join(rules)}", *chunk]
            report = json.loads(_exec(cmd, mod_dir, env, ok=(0, 1)) or "{}")
            read += int((report.get("Stats") or {}).get("files") or 0)
            for r in report.get("Issues") or []:
                line = str(r.get("line", "0")).split("-")[0]
                out.hits.append(
                    Hit(
                        "gosec",
                        r["rule_id"],
                        _rel(r["file"], root),
                        int(line) if line.isdigit() else 0,
                        str(r.get("severity", "")),
                        str(r.get("confidence", "")),
                    )
                )
        if read == 0:
            out.unread |= {f for f in files if _in_module(f, mod)}
    return out
