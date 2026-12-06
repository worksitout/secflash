"""Is a key gitleaks found in the history still in the newest commit? Reads the reported lines
at the leak's commit (git show), finds the key with gitleaks' own rule (or the redacted match as a
template), and looks for it in the file as checked out at the scanned commit. All in memory: the
key is never stored, logged or sent anywhere. The same key also tells secret_triage whether the
match is a secret at all, and gives the leak a key id (app.security.crypto.keyed_id: an HMAC with
the install's key, never the key), so the same key found in several places is one finding.
Uses: subprocess (git), security.gitleaks, secret_triage, app.security.crypto. Used by:
worker.jobs.code_secrets, worker.jobs.code_upload (read_in_files: the same triage and key id for
files with no history).
"""

import re
import shutil
import subprocess  # noqa: S404 (fixed binary and arguments, no shell)
from pathlib import Path
from typing import Any, NamedTuple

from app.security.crypto import keyed_id
from worker.jobs.secret_triage import GENERIC, by_file, not_a_secret, value_note
from worker.jobs.security.gitleaks import rule_secrets

MAX_FILE = 2_000_000  # bytes read per file
MAX_CHECKED = 200  # leaks checked per scan; the rest say "couldn't tell"
# Files on disk (an upload, an archive) are read without git, so many more can be checked.
MAX_READ_IN_FILES = 2000
REDACTED = "REDACTED"
_SHA = re.compile(r"[0-9a-f]{7,64}")


def _lines(text: str, start: int, end: int) -> str:
    rows = text.splitlines()
    return "\n".join(rows[max(start - 1, 0) : max(end, start)])


def _from_template(match: str, text: str) -> list[str]:
    """The key in text, using gitleaks' redacted match (context around REDACTED) as a template."""
    parts = match.split(REDACTED)
    if len(parts) < 2 or not any(p.strip() for p in parts):
        return []
    pattern = re.escape(parts[0]) + "(.+?)" + r"\1".join(re.escape(p) for p in parts[1:])
    m = re.search(pattern, text)
    return [m.group(1)] if m else []


def _keys(text: str, leak: dict[str, Any], start: int, end: int) -> tuple[list[str], str]:
    """The keys of one leak and the lines they were read from. The generic pattern runs over a
    line break (a name with an empty value, then the next line): when the reported lines hold
    no match, the line after them is read too."""
    rule = str(leak.get("RuleID") or "")
    window = _lines(text, start, end)
    keys = [k for k in rule_secrets(window, rule) if k]
    keys = keys or _from_template(str(leak.get("Match") or ""), window)
    if not keys and rule.startswith(GENERIC):
        wider = _lines(text, start, end + 1)
        keys = [k for k in rule_secrets(wider, rule) if k]
        window = wider if keys else window
    return keys, window


def _at_commit(repo_dir: Path, commit: str, file: str) -> str | None:
    git = shutil.which("git")
    if git is None or not _SHA.fullmatch(commit):
        return None
    proc = subprocess.run(  # noqa: S603
        [git, "-C", str(repo_dir), "show", f"{commit}:{file}"],
        capture_output=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0 or len(proc.stdout) > MAX_FILE:
        return None
    return proc.stdout.decode("utf-8", errors="replace")


def _at_head(repo_dir: Path, file: str) -> str:
    """The file in the checkout (the scanned commit); "" when it is gone or outside the repo."""
    root = repo_dir.resolve()
    path = (repo_dir / file).resolve()
    if not path.is_relative_to(root) or not path.is_file() or path.stat().st_size > MAX_FILE:
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


class Read(NamedTuple):
    """What reading a leak's key back gave. Everything is None when it couldn't be read."""

    in_head: bool | None  # still in that file at the scanned commit
    not_secret: str | None  # secret_triage's reason when it is no secret at all
    key_id: str | None  # names the key without being it; the same key gives the same id
    note: str | None = None  # secret_triage.value_note: reported, but most likely not real


UNREAD = Read(None, None, None)
KEY_ID_PURPOSE = "leaked-key"


def read(repo_dir: Path, leak: dict[str, Any]) -> Read:
    file = str(leak.get("File") or "")
    commit = str(leak.get("Commit") or "")
    start = int(leak.get("StartLine") or 0)
    end = int(leak.get("EndLine") or start)
    if not file or start < 1:
        return UNREAD
    if by_file(str(leak.get("RuleID") or ""), file):
        return _unread(leak)  # the file's name says enough: nothing is read
    try:
        old = _at_commit(repo_dir, commit, file)
    except (OSError, subprocess.TimeoutExpired):
        return UNREAD
    if old is None:
        return UNREAD
    rule = str(leak.get("RuleID") or "")
    keys, window = _keys(old, leak, start, end)
    if not keys:
        return UNREAD
    skip = not_a_secret(rule, file, keys, window, old, start)
    note = None if skip else value_note(rule, file, keys, old, start)
    key_id = keyed_id("\n".join(sorted(set(keys))), KEY_ID_PURPOSE)
    try:
        head = _at_head(repo_dir, file)
    except OSError:
        return Read(None, skip, key_id, note)
    return Read(any(k in head for k in keys), skip, key_id, note)


def inspect(repo_dir: Path, leak: dict[str, Any]) -> tuple[bool | None, str | None]:
    """(still_in_head, not_a_secret): the first as still_in_head says; the second a reason when
    the key found is public by design, a placeholder or a name (secret_triage), else None."""
    got = read(repo_dir, leak)
    return got.in_head, got.not_secret


def still_in_head(repo_dir: Path, leak: dict[str, Any]) -> bool | None:
    """True: the key is still in that file at the scanned commit. False: only in history.
    None: couldn't tell (git missing, the commit's file unreadable or the key not located)."""
    return inspect(repo_dir, leak)[0]


def read_in_files(repo_dir: Path, leak: dict[str, Any]) -> Read:
    """read for a match in files that have no git history (an uploaded zip, a host's archive):
    the key is read from the file as it is on disk. not_secret is secret_triage's reason, and
    key_id names the key, so a finding is told apart by its key and not by its line. in_head is
    always None: there is no history to compare with."""
    file = str(leak.get("File") or "")
    start = int(leak.get("StartLine") or 0)
    if not file or start < 1:
        return UNREAD
    rule = str(leak.get("RuleID") or "")
    if by_file(rule, file):
        return _unread(leak)
    try:
        text = _at_head(repo_dir, file)
    except OSError:
        return UNREAD
    keys, window = _keys(text, leak, start, int(leak.get("EndLine") or start))
    if not keys:
        return UNREAD
    skip = not_a_secret(rule, file, keys, window, text, start)
    note = None if skip else value_note(rule, file, keys, text, start)
    return Read(None, skip, keyed_id("\n".join(sorted(set(keys))), KEY_ID_PURPOSE), note)


def not_secret_in_files(repo_dir: Path, leak: dict[str, Any]) -> str | None:
    """secret_triage's reason for a match in files that have no git history (an uploaded zip):
    the key is read from the file as it is on disk. None when it is a secret or can't be read."""
    return read_in_files(repo_dir, leak).not_secret


def in_order(report: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The leaks by file and line. Betterleaks writes them in no fixed order, so without this the
    read cap fell on other leaks each scan, and a key read once (and judged) was unread the next."""
    return sorted(report, key=lambda x: (str(x.get("File") or ""), int(x.get("StartLine") or 0)))


def read_all(repo_dir: Path, report: list[dict[str, Any]]) -> list[Read]:
    """read for each leak in a gitleaks report, in order; UNREAD past MAX_CHECKED. A leak whose
    file name alone says it is no secret is not read, so it does not count against the cap."""
    out, n = [], 0
    for leak in report:
        if n >= MAX_CHECKED or by_file(str(leak.get("RuleID") or ""), str(leak.get("File") or "")):
            out.append(_unread(leak))
            continue
        n += 1
        out.append(read(repo_dir, leak))
    return out


def _unread(leak: dict[str, Any]) -> Read:
    """A leak past the cap: not read back, but its rule and file name alone can still say it is
    no secret (a lock file's checksum)."""
    reason = by_file(str(leak.get("RuleID") or ""), str(leak.get("File") or ""))
    return Read(None, reason, None) if reason else UNREAD


def inspect_all(
    repo_dir: Path, report: list[dict[str, Any]]
) -> list[tuple[bool | None, str | None]]:
    """inspect for each leak in a gitleaks report, in order; (None, None) past MAX_CHECKED."""
    return [(got.in_head, got.not_secret) for got in read_all(repo_dir, report)]
