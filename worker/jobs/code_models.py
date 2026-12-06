"""AI model files, part of the code scan: picklescan (MIT, its own venv, a separate process) reads
the pickle-based model files in the repo (.pkl, .pt, .pth, .ckpt, .bin, .joblib, .npy, .npz and
the like) and lists the functions each would import when loaded. A file importing ones that run
commands or code is critical (SF-SEC-775); one importing functions picklescan doesn't know to be
safe is info (SF-SEC-776); a file of plain tensors and numbers says nothing.

picklescan reads the pickle's instructions and runs none of them; nothing in the repo is loaded.
It runs as /opt/picklescan/bin/python -I (no repo folder on its import path) with a bare
environment, 2 minutes and 1.5 GB of address space. Files with a name picklescan reads that are
often not pickles (.bin, .dat, .data, .zip) are opened only when they start like a pickle or a
zip. Symlinks are never followed. A file over the size cap, or one picklescan could not read,
counts as not read and keeps its old issue open; a run that failed keeps them all.
Uses: subprocess (prlimit where present, picklescan through infra/model-scan/scan_models.py),
core.codes, core.findings, core.repo_scope, worker.jobs.repo_scan (folders skipped).
Used by: worker.jobs.code_scan.
"""

import json
import os
import shutil
import subprocess  # noqa: S404 (fixed binaries and arguments, no shell)
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

from core.codes import resolve
from core.codes.repo_models_mcp import MODEL_PREFIX
from core.findings import Category, FindingIn, Severity
from core.repo_scope import path_in_scope
from worker.jobs.repo_scan import SKIP_DIRS, storable

TOOL = "picklescan"
TIMEOUT = 120
MEMORY_CAP = 1536 * 1024 * 1024  # address space of the picklescan process
MAX_FILES = 200
MAX_FILE_BYTES = 2 * 1024 * 1024 * 1024
MAX_LISTED = 10  # imports named in the summary
WRAPPER = Path(__file__).resolve().parents[2] / "infra" / "model-scan" / "scan_models.py"
# Endings picklescan reads (its own lists, less .7z: its 7-Zip extra isn't installed).
ALWAYS = {".pkl", ".pickle", ".joblib", ".pt", ".pth", ".ckpt", ".npy", ".npz"}
SNIFFED = {".bin", ".dat", ".data", ".zip"}  # opened only when the first bytes say so
PICKLE_START = tuple(bytes([0x80, n]) for n in range(2, 6))  # protocol 2 to 5
ZIP_START = b"PK\x03\x04"
DANGEROUS, SUSPICIOUS = "dangerous", "suspicious"


@dataclass
class ModelScan:
    findings: list[FindingIn] = field(default_factory=list)
    status: str = ""
    ran: bool = False  # picklescan read the files; False leaves every old issue open
    unread: set[str] = field(default_factory=set)

    def keep_open(self, check_id: str, evidence: dict[str, Any] | None) -> bool:
        if not check_id.startswith(MODEL_PREFIX):
            return False
        return not self.ran or (evidence or {}).get("file") in self.unread


def python() -> str | None:
    """picklescan's own Python: the worker image's venv, or one named for dev and tests."""
    for cand in (os.environ.get("SECFLASH_PICKLESCAN_PYTHON", ""), "/opt/picklescan/bin/python"):
        if cand and Path(cand).is_file():
            return cand
    return None


def _looks_like_model(path: Path) -> bool:
    suffix = path.suffix.lower()
    if suffix in ALWAYS:
        return True
    if suffix not in SNIFFED:
        return False
    with path.open("rb") as f:
        head = f.read(4)
    return head.startswith(PICKLE_START) or (head == ZIP_START and suffix in (".bin", ".zip"))


def find_files(root: Path, include: list[str], exclude: list[str]) -> tuple[list[str], set[str]]:
    """Model files in scope, repo-relative: (to read, left out for size or count)."""
    found: list[str] = []
    left: set[str] = set()
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            path = Path(folder) / name
            rel = path.relative_to(root).as_posix()
            if path.suffix.lower() not in ALWAYS | SNIFFED or not storable(rel):
                continue
            if path.is_symlink() or not path.is_file() or not path_in_scope(rel, include, exclude):
                continue
            if not _looks_like_model(path):
                continue
            if path.stat().st_size > MAX_FILE_BYTES or len(found) >= MAX_FILES:
                left.add(rel)
                continue
            found.append(rel)
    return found, left


def command(py: str, listing: Path) -> list[str]:
    cmd = [py, "-I", str(WRAPPER), str(listing)]
    prlimit = shutil.which("prlimit")  # util-linux, in the worker image; absent on a dev laptop
    return [prlimit, f"--as={MEMORY_CAP}", "--", *cmd] if prlimit else cmd


def parse(raw: str, root: Path) -> dict[str, dict[str, Any]]:
    """picklescan's answers by repo-relative file."""
    out = {}
    for line in raw.splitlines():
        if not line.startswith("{"):
            continue
        row = json.loads(line)
        rel = Path(str(row["file"])).relative_to(root).as_posix()
        out[rel] = row
    return out


def _finding(rel: str, kind: str, names: list[str], repo: str, sha: str) -> FindingIn:
    check_id = MODEL_PREFIX + kind
    code = resolve(check_id, "code")
    blob = f"https://github.com/{repo}/blob/{sha}/{quote(rel)}"
    listed = ", ".join(names[:MAX_LISTED]) + (
        f" and {len(names) - MAX_LISTED} more" if len(names) > MAX_LISTED else ""
    )
    summary = (
        f"Loading this file would call {listed}. These run commands or code, so loading the "
        "file runs whatever its maker put there."
        if kind == "dangerous"
        else f"Loading this file would import {listed}, which picklescan does not know to be safe."
    )
    return FindingIn(
        check_id=check_id,
        category=Category.code,
        severity=Severity.critical if kind == "dangerous" else Severity.info,
        title=f"{code.name}: {rel}",
        location=f"{repo}/{rel}#model",
        summary=summary,
        evidence={
            "tool": TOOL,
            "file": rel,
            "imports": names[:50],
            "commit": sha[:12],
            "link": blob,
        },
        fix=" ".join(code.preset.steps) if code.preset else "",
    )


def to_findings(rows: dict[str, dict[str, Any]], repo: str, sha: str) -> list[FindingIn]:
    out = []
    for rel, row in sorted(rows.items()):
        seen: dict[str, list[str]] = {DANGEROUS: [], SUSPICIOUS: []}
        for module, name, safety in row.get("globals") or []:
            if safety in seen:
                seen[safety].append(f"{module}.{name}")
        if seen[DANGEROUS]:
            out.append(_finding(rel, "dangerous", sorted(set(seen[DANGEROUS])), repo, sha))
        elif seen[SUSPICIOUS]:
            out.append(_finding(rel, "unknown", sorted(set(seen[SUSPICIOUS])), repo, sha))
    return out


def scan(
    root: Path, repo: str, sha: str, include: list[str], exclude: list[str], work: Path
) -> ModelScan:
    files, left = find_files(root, include, exclude)
    if not files:
        state = "no model files" if not left else f"{len(left)} model files left out"
        return ModelScan(status=state, ran=True, unread=left)
    py = python()
    if py is None:
        return ModelScan(status="not installed", unread=left)
    box = work / "models"
    box.mkdir(exist_ok=True)
    listing = box / "files.json"
    listing.write_text(json.dumps([str(root / f) for f in files]), encoding="utf-8")
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(box)}
    try:
        proc = subprocess.run(  # noqa: S603
            command(py, listing),
            cwd=box,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return ModelScan(status=f"failed: over {TIMEOUT} seconds", unread=left)
    if proc.returncode != 0:
        err = proc.stderr.strip()[-200:]
        return ModelScan(status=f"failed: exit {proc.returncode}: {err}", unread=left)
    try:
        rows = parse(proc.stdout, root)
    except (ValueError, KeyError) as exc:
        return ModelScan(status=f"unreadable output: {str(exc)[:200]}", unread=left)
    unread = left | {f for f in files if f not in rows or rows[f].get("error")}
    found = to_findings({f: r for f, r in rows.items() if f in files}, repo, sha)
    status = f"ran: {len(files)} files, {len(found)} found"
    if unread:
        status += f", {len(unread)} not read"
    return ModelScan(found, status, ran=True, unread=unread)
