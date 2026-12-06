"""secflash hook post-edit --client <client>: the after-an-edit hook. It reads the hook's JSON,
finds the file(s) the agent just wrote (secflash_cli.clients), reads each as saved and sends a
source file to SecFlash's check_file (path from the repo root, the whole text, SECFLASH_APP_ID
when set). Skipped like the VS Code add-on and the pre-commit hook: not a source ending
(editor/vscode/src/core/files.ts), over 512,000 bytes, binary, or under node_modules, dist,
build, .git, vendor or a minified file. A package list (package.json, requirements*.txt,
pyproject.toml) is compared with the last commit and its new or changed packages go to
check_packages. Findings come back as feedback the agent must deal with; a clean file says
nothing. SecFlash not reachable: allow with one warning line (feedback only with
SECFLASH_STRICT=1); check_file's 30 a minute refusal: one line, no feedback.
Cursor's afterFileEdit can't answer the agent, so its feedback waits in a small file per
conversation (pending_dir) and `secflash hook stop --client cursor` sends it as followup_message.
Uses: httpx, secflash_cli (clients, creds, manifests, mcp, safe). Used by: secflash_cli.hooks,
tests/test_agent_plugs.py.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

import httpx

from secflash_cli import creds as creds_mod
from secflash_cli.clients import cwd_of, edited_paths
from secflash_cli.manifests import changed_packages, is_manifest
from secflash_cli.mcp import McpClient, McpError, mask
from secflash_cli.safe import ALLOW, BLOCK, check_installs, endpoint, strict

PREFIX = "SecFlash: "
MAX_BYTES = 512_000  # check_file's own cap
MAX_FILES = 5  # one edit rarely touches more; check_file takes 30 a minute per token
MAX_FINDINGS = 40
ENDINGS = (
    ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte",
    ".rb", ".rake", ".php", ".java", ".kt", ".cs", ".rs", ".swift", ".m", ".mm", ".sql",
    ".erb", ".haml", ".slim", ".twig", ".cshtml", ".razor", ".yaml", ".yml",
    ".go", ".ex", ".exs", ".c", ".h", ".cc", ".cpp", ".hpp", ".dart", ".scala", ".lua", ".vb",
    ".clj", ".cljs", ".cls", ".trigger", ".sh", ".bash", ".pl", ".pm", ".cr", ".r",
)  # fmt: skip
EXCLUDED_DIRS = {"node_modules", "dist", "build", ".git", "vendor"}
RATE_LIMITED = "times in the last minute"


@dataclass
class Result:
    feedback: list[str] = field(default_factory=list)  # for the agent: it must deal with these
    warnings: list[str] = field(default_factory=list)  # for the person: one line each


def is_source(name: str) -> bool:
    return name.lower().endswith(ENDINGS) or name.startswith(".env")


def excluded(rel: str) -> bool:
    parts = PurePosixPath(rel).parts
    name = parts[-1].lower() if parts else ""
    return bool(EXCLUDED_DIRS & set(parts[:-1])) or name.endswith((".min.js", "-min.js"))


def repo_root(folder: Path) -> Path | None:
    git = shutil.which("git")
    if git is None:
        return None
    try:
        shown = subprocess.run(  # noqa: S603 (git's own path and a fixed argv, no shell)
            [git, "-C", str(folder), "rev-parse", "--show-toplevel"],
            capture_output=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    out = shown.stdout.decode("utf-8", "replace").strip()
    return Path(out) if shown.returncode == 0 and out else None


def relative(path: Path, cwd: Path) -> str:
    """The path from the repo root (or the hook's folder, without git), with forward slashes."""
    for base in (repo_root(path.parent), cwd):
        if base is None:
            continue
        try:
            return path.resolve().relative_to(base.resolve()).as_posix()
        except ValueError:
            continue
    return path.name


def _plain(value: object, limit: int = 400) -> str:
    text = "".join(ch if ch.isprintable() else " " for ch in str(value or ""))
    return re.sub(r"\s+", " ", text).strip()[:limit]


def file_feedback(rel: str, findings: list[dict[str, Any]], token: str) -> str:
    lines = [
        f"SecFlash checked {rel} as it was saved and found {len(findings)} "
        f"problem{'s' if len(findings) != 1 else ''}:"
    ]
    for f in findings[:MAX_FINDINGS]:
        where = f"line {f.get('line')}" if f.get("line") else "the file"
        what, fix = _plain(f.get("what")), _plain(f.get("fix"))
        lines.append(
            f"- {where}, {_plain(f.get('code'), 40)}, {_plain(f.get('severity'), 20)}: {what}"
            + (f" Fix: {fix}" if fix else "")
        )
    if len(findings) > MAX_FINDINGS:
        lines.append(f"- and {len(findings) - MAX_FINDINGS} more.")
    lines.append(
        f"Fix them in {rel}, changing only what they need. SecFlash checks the file again on the "
        "next save. If a finding looks wrong, say why in one line and leave that code as it is."
    )
    return mask("\n".join(lines), token)


def _not_checked(out: Result, rel: str, why: str, env: Mapping[str, str]) -> None:
    if strict(env):
        out.feedback.append(
            f"SecFlash couldn't check {rel} ({why}) and SECFLASH_STRICT is set: don't go on "
            "until SecFlash can check it."
        )
    else:
        out.warnings.append(f"{PREFIX}{rel} was not checked: {why}")


def _check_source(
    out: Result,
    client: McpClient,
    path: Path,
    rel: str,
    env: Mapping[str, str],
) -> None:
    try:
        raw = path.read_bytes()
    except OSError:
        return
    if len(raw) > MAX_BYTES or b"\0" in raw:
        return
    args: dict[str, Any] = {"path": rel, "content": raw.decode("utf-8", "replace")}
    app_id = env.get("SECFLASH_APP_ID", "").strip()
    if app_id.isdigit():
        args["app_id"] = int(app_id)
    res = client.call("check_file", args)
    if not res.ok:
        if RATE_LIMITED in res.text:
            out.warnings.append(
                f"{PREFIX}{rel} wasn't checked: the token's 30 files a minute are used up. It is "
                "checked on its next save."
            )
            return
        _not_checked(out, rel, res.text.rstrip(". ") or "SecFlash refused the check", env)
        return
    data = res.data if isinstance(res.data, dict) else {}
    findings = [f for f in data.get("findings") or [] if isinstance(f, dict)]
    if findings:
        out.feedback.append(file_feedback(rel, findings, client.token))
    elif data.get("complete") is False:
        out.warnings.append(f"{PREFIX}{rel}: part of the check didn't run this time (busy).")


def _check_manifest(
    out: Result,
    path: Path,
    rel: str,
    env: Mapping[str, str],
    http: httpx.Client | None,
    store: creds_mod.Store | None,
    timeout: float,
) -> None:
    found = changed_packages(path)
    if found is None or not found.packages:
        return
    checked = check_installs([found], env, http=http, store=store, timeout=timeout)
    if checked.unreachable:
        _not_checked(out, f"the packages in {rel}", checked.unreachable.rstrip(". "), env)
        return
    if checked.verdict == ALLOW:
        return
    lines = [f"SecFlash checked the packages added or changed in {rel}:"]
    lines += [f"- {r}" for r in checked.reasons]
    if checked.verdict == BLOCK:
        lines.append(
            f"Take the blocked packages out of {rel} before anything installs them, and find "
            "the real package name (its docs or the registry). Ask the person about the others."
        )
    else:
        lines.append(f"Ask the person before anything installs these packages from {rel}.")
    out.feedback.append("\n".join(lines))


def check_edit(
    client_name: str,
    data: dict[str, Any],
    env: Mapping[str, str],
    *,
    http: httpx.Client | None = None,
    store: creds_mod.Store | None = None,
    timeout: float = 8.0,
) -> Result:
    """Check the files one edit wrote."""
    out = Result()
    cwd = Path(cwd_of(client_name, data) or Path.cwd())
    todo: list[tuple[Path, str, bool]] = []  # path, repo-relative path, is a manifest
    for raw in edited_paths(client_name, data)[:MAX_FILES]:
        path = Path(raw) if Path(raw).is_absolute() else cwd / raw
        if not path.is_file():
            continue
        rel = relative(path, cwd)
        if excluded(rel):
            continue
        if is_manifest(path.name):
            todo.append((path, rel, True))
        elif is_source(path.name):
            todo.append((path, rel, False))
    if not todo:
        return out
    found = creds_mod.resolve(env, store)
    for path, rel, manifest in todo:
        if manifest:
            _check_manifest(out, path, rel, env, http, store, timeout)
            continue
        if found is None:
            _not_checked(out, rel, "SecFlash isn't set up here (run secflash login)", env)
            continue
        try:
            client = McpClient(
                endpoint(found.url), found.token, http or httpx.Client(timeout=timeout)
            )
            _check_source(out, client, path, rel, env)
        except McpError as exc:
            _not_checked(out, rel, mask(str(exc), found.token).rstrip(". "), env)
    return out


# Cursor: findings wait here until the agent stops.


def pending_dir(env: Mapping[str, str]) -> Path:
    return Path(env.get("SECFLASH_STATE_DIR") or Path(tempfile.gettempdir()) / "secflash-hooks")


def _pending_file(env: Mapping[str, str], data: dict[str, Any]) -> Path:
    key = str(data.get("conversation_id") or cwd_of("cursor", data) or "default")
    name = hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()[:24]
    return pending_dir(env) / f"cursor-{name}.json"


def _load(path: Path) -> dict[str, str]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {str(k): str(v) for k, v in doc.items()} if isinstance(doc, dict) else {}


def remember(env: Mapping[str, str], data: dict[str, Any], feedback: list[str]) -> None:
    """Keep (or, when clean, drop) the feedback for the file Cursor just edited."""
    path = _pending_file(env, data)
    pending = _load(path)
    key = str(data.get("file_path") or "")
    if feedback:
        pending[key] = "\n\n".join(feedback)
    elif key in pending:
        del pending[key]
    else:
        return
    if not pending:
        path.unlink(missing_ok=True)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(pending, f)


def followup(env: Mapping[str, str], data: dict[str, Any]) -> str:
    """Cursor's stop hook: the waiting feedback as one followup_message (and the waiting file
    emptied), or {} when there is none or the run was stopped by the person."""
    path = _pending_file(env, data)
    pending = _load(path)
    if not pending or data.get("status") not in (None, "completed"):
        return "{}"
    path.unlink(missing_ok=True)
    text = "\n\n".join(pending.values())
    return json.dumps({"followup_message": text})
