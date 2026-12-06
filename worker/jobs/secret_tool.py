"""The program that reads code for leaked keys, and its arguments: Betterleaks (MIT, by gitleaks'
authors), in gitleaks' place; gitleaks runs when Betterleaks is not installed or
SECFLASH_SECRET_SCANNER names it. Both take the same arguments and write the same report. Only
Betterleaks can ask a key's service whether the key still works (`--validation`); key_status reads
its answer; split_validation keeps the kinds of key whose issue was marked expected (a decoy)
out of the asking. Never reads or keeps a key: the report is redacted by the program.
Uses: the standard library only.
Used by: worker.jobs (code_secrets, code_upload, code_scan, change_review.steps, build.finds),
scripts/check_betterleaks.sh.
"""

import json
import os
import re
import shutil
from collections.abc import Iterable
from typing import Any

BETTERLEAKS = "betterleaks"
GITLEAKS = "gitleaks"
ENV = (
    "SECFLASH_SECRET_SCANNER"  # "gitleaks" or "betterleaks": which one runs, whatever is installed
)

# --redact: the key itself is never written to the report. No --config and no
# --unsafe-auto-load-config: the program's own rules run, never a config file from the repo.
REPORT = [
    "--report-format", "json", "--report-path", "-",
    "--redact", "--no-banner", "--log-level", "error",
]  # fmt: skip

# Asking each key's service whether it still works (Betterleaks 1.x). The key goes to that
# service's own address and nowhere else. Capped: 10 seconds a request, 4 at a time, 5 a second,
# 25 per service address in one scan. Never --validation-env-vars (it lets a rule read the
# worker's environment) and never --validation-debug (it writes request details to the report).
VALIDATE = [
    "--validation", "--validation-timeout", "10s", "--validation-workers", "4",
    "--validation-rps", "5", "--validation-max-requests", "25",
]  # fmt: skip

_RULE_ID = re.compile(r"[A-Za-z0-9][\w.-]{0,99}")  # a rule id from our own issue rows

WORKS = "works"
REVOKED = "revoked"
NOT_CHECKED = "not_checked"
STATUSES = (WORKS, REVOKED, NOT_CHECKED)

# Betterleaks' ValidationStatus. Anything else (needs_validation, unknown, error, none, or a rule
# with no check of its own) is "not checked": nothing is claimed that the service didn't say.
_STATUS = {"valid": WORKS, "invalid": REVOKED, "revoked": REVOKED}


def name() -> str:
    """The program that runs: Betterleaks, unless only gitleaks is installed or ENV names one."""
    forced = os.environ.get(ENV, "").strip().lower()
    if forced in (BETTERLEAKS, GITLEAKS):
        return forced
    if shutil.which(BETTERLEAKS) is None and shutil.which(GITLEAKS) is not None:
        return GITLEAKS
    return BETTERLEAKS


def can_validate() -> bool:
    return name() == BETTERLEAKS


def _validate(validate: bool) -> list[str]:
    return VALIDATE if validate and can_validate() else []


def git_cmd(root: str, commits: str | None = None, validate: bool = False) -> list[str]:
    """The whole git history of the clone at root; commits (a git range, base..head) keeps it to
    the commits a change added. validate: also ask each key's service whether it still works."""
    cmd = [name(), "git", root, *REPORT, *_validate(validate)]
    return [*cmd, f"--log-opts={commits}"] if commits else cmd


def dir_cmd(root: str, validate: bool = False) -> list[str]:
    """The files under root as they are, no git."""
    return [name(), "dir", root, *REPORT, *_validate(validate)]


def split_validation(cmd: list[str], quiet: Iterable[str]) -> list[list[str]]:
    """The command as one or two runs, so no key of a quiet rule (one whose issue was marked
    expected, such as a decoy) is sent to its service: the asking run with those rules off, and
    the same scan without asking for those rules only. Their keys come back not checked. One
    run, unchanged, when nothing is quiet or the command doesn't ask."""
    rules = sorted({r for r in quiet if _RULE_ID.fullmatch(r)})
    at = next((i for i in range(len(cmd)) if cmd[i : i + len(VALIDATE)] == VALIDATE), None)
    if not rules or at is None:
        return [cmd]
    asking = [*cmd, *(a for r in rules for a in ("--disable-rule", r))]
    plain = cmd[:at] + cmd[at + len(VALIDATE) :]
    return [asking, [*plain, *(a for r in rules for a in ("--enable-rule", r))]]


def merged(raws: Iterable[str]) -> str:
    """The reports of split_validation's runs as one report."""
    leaks: list[Any] = []
    for raw in raws:
        leaks += json.loads(raw or "[]")
    return json.dumps(leaks)


def key_status(leak: dict[str, Any]) -> str:
    """What the key's service said about one reported leak: works, revoked or not_checked."""
    return _STATUS.get(str(leak.get("ValidationStatus") or "").strip().lower(), NOT_CHECKED)


def overall(statuses: Iterable[str | None]) -> str | None:
    """One status for a key found in several places: works when any place's answer was, revoked
    when one was and none works, else not_checked. None when no place was asked about."""
    seen = {s for s in statuses if s}
    if not seen:
        return None
    return next(s for s in STATUSES if s in seen) if seen & set(STATUSES) else NOT_CHECKED


def checked_note(statuses: Iterable[str | None]) -> str:
    """For the scan's list of scanners: "keys checked: 1 still works, 2 revoked, 0 not checked"."""
    got = [s for s in statuses if s]
    if not got:
        return ""
    works, revoked = got.count(WORKS), got.count(REVOKED)
    return (
        f"keys checked: {works} still work{'s' if works == 1 else ''}, {revoked} revoked, "
        f"{len(got) - works - revoked} not checked"
    )
