"""The code scan's leaked keys: Betterleaks (or gitleaks: worker.jobs.secret_tool) over the git
history (--redact, so the key is never read back), turned into findings. One finding per key,
not per place: leaks of the same rule whose key has the same id (worker.jobs.secret_head: an
HMAC with the install's key, never the key itself) are one finding that lists its places. A
leak whose key couldn't be read back stays its own finding, so nothing is merged on a guess.
Still in the newest commit is "rotate and remove", only in history is "rotate"; a finding takes
the worst state among its places. With key checks on (Settings), the report also says what each
key's service answered: the finding carries evidence["key_status"] (works, revoked,
not_checked), and a key that still works is critical.
Uses: core.findings, worker.jobs.secret_head, worker.jobs.secret_triage, worker.jobs.secret_tool.
Used by: worker.jobs.code_scan (which also re-exports these names), worker.jobs.change_review.
"""

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from core.findings import SEVERITY_RANK, Category, FindingIn, Severity
from worker.jobs import secret_head, secret_tool, secret_triage

MAX_PLACES = 20  # places kept per finding; places_count keeps the true number

SECRET_TEXT: dict[bool | None, tuple[Severity, str, str]] = {
    # Still in the newest commit: the code itself hands it out.
    True: (
        Severity.critical,
        "It is still in this file in the newest commit, and in the git history.",
        "Rotate it: revoke it at the service that issued it and create a new one. Then remove it "
        "from the file and keep secrets out of the repo (environment variables or a secrets "
        "manager).",
    ),
    # Only in history: removed from the code, still readable in old commits.
    False: (
        Severity.medium,
        "It is no longer in the newest commit, but it stays in the git history, where anyone who "
        "can read the repo can find it.",
        "Rotate it: revoke it at the service that issued it and create a new one; that is what "
        "makes it harmless. Removing it from the history (git filter-repo) is optional.",
    ),
    # Couldn't tell: treat it as the worse case.
    None: (
        Severity.critical,
        "It is in the git history. Even if the file was changed or deleted later, anyone who can "
        "read the repo's history can find it.",
        "Revoke it at the service that issued it and create a new one; that is what makes it "
        "harmless. Then keep secrets out of the repo (environment variables or a secrets "
        "manager).",
    ),
}


LEAKED_IN_HISTORY = (
    "It is no longer in the newest commit, but a leaked key stays valid until it is revoked, and "
    "it is still readable in the git history by anyone who can read the repo."
)
GENERIC_NOTE = (
    " The rule is a generic pattern, so it may not be a real key: check it before rotating."
)

KEY_STATUS = "key_status"  # evidence: what the key's service answered (secret_tool.STATUSES)
STATUS_TEXT = {
    secret_tool.WORKS: " It still works: the service that issued it accepted it during this scan.",
    secret_tool.REVOKED: " The service that issued it did not accept it during this scan.",
}

Place = dict[str, Any]  # file, line, commit, date, link and, when known, in_newest_commit, note


def with_status(
    severity: Severity, summary: str, status: str | None
) -> tuple[Severity, str, dict[str, str]]:
    """A key's severity, summary and evidence once its service was asked (status None: it was
    not, and nothing changes). A key that still works is critical, whatever the rule or file."""
    if status is None:
        return severity, summary, {}
    if status == secret_tool.WORKS:
        severity = Severity.critical
    return severity, summary + STATUS_TEXT.get(status, ""), {KEY_STATUS: status}


def _text(
    rule: str, state: bool | None, files: list[str], status: str | None = None
) -> tuple[Severity, str, str, dict[str, str]]:
    """Severity, summary, fix and status evidence for a key in this state. The generic rule
    never goes above medium. A rule that matches any token's shape (generic, a curl header, a
    JWT) is rated lower when every file it is in is documentation (an example, most likely:
    secret_triage.docs_level); a provider-specific rule stays critical even when only in history,
    whatever the file. status (with_status) is what the key's service answered."""
    severity, summary, fix = SECRET_TEXT[state]
    if rule.startswith("generic"):
        severity = min(severity, Severity.medium, key=SEVERITY_RANK.__getitem__)
        summary += GENERIC_NOTE
    elif state is False:
        severity, summary = Severity.critical, LEAKED_IN_HISTORY
    cap = secret_triage.docs_level(rule)
    if cap is not None and files and all(secret_triage.in_docs(f) for f in files):
        severity = min(severity, cap, key=SEVERITY_RANK.__getitem__)
        summary += secret_triage.DOCS_NOTE
    severity, summary, checked = with_status(severity, summary, status)
    return severity, summary, fix, checked


def shared_note(places: list[Place]) -> dict[str, str]:
    """evidence["value_note"] when every place of the key has the same note (secret_triage
    .value_note: an API documentation example, a CI file's test value), else nothing."""
    notes = {p.get("note") for p in places}
    note = notes.pop() if len(notes) == 1 else None
    return {"value_note": str(note)} if note else {}


def _place(
    leak: dict[str, Any],
    repo: str,
    state: bool | None,
    note: str | None = None,
    checked: bool = False,
) -> Place:
    file, commit, line = leak["File"], leak["Commit"], leak.get("StartLine")
    place: Place = {
        "file": file,
        "line": line,
        "commit": commit[:12],
        "date": leak.get("Date"),
        "link": f"https://github.com/{repo}/blob/{commit}/{file}#L{line}",
    }
    if state is not None:
        place["in_newest_commit"] = state
    if note:
        place["note"] = note
    if checked:
        place[KEY_STATUS] = secret_tool.key_status(leak)
    return place


def _alone(rule: str, repo: str, place: Place) -> FindingIn:
    """A leak whose key couldn't be read back: one finding for this one place."""
    severity, summary, fix, checked = _text(
        rule, place.get("in_newest_commit"), [str(place["file"])], place.get(KEY_STATUS)
    )
    return FindingIn(
        check_id=f"code.secret.{rule}",
        category=Category.code,
        severity=severity,
        title=f"A {rule} was committed in {place['file']}",
        location=f"{repo}/{place['file']}#{place['commit']}:{place['line']}",
        summary=summary,
        evidence={
            "rule": rule,
            **{k: v for k, v in place.items() if k not in ("note", KEY_STATUS)},
            **shared_note([place]),
            **checked,
        },
        fix=fix,
    )


def _worst(places: list[Place]) -> bool | None:
    """Still in the newest commit if any place is; couldn't tell if any place couldn't."""
    states = [p.get("in_newest_commit") for p in places]
    if True in states:
        return True
    return None if None in states else False


def _one_key(
    rule: str,
    key_id: str,
    repo: str,
    found: list[Place],
    in_scope: Callable[[str], bool] | None,
    cap: int | None,
) -> FindingIn:
    """One finding for one key. Its places: each file, line and commit once; those in files
    outside the scan scope are left out when another place is in scope (a key only in files out
    of scope keeps them, and the scan drops it like any out-of-scope finding). The first place
    is the primary one, which fills the evidence's own file, line, commit, date and link: one
    still in the newest commit if there is one, else the newest."""
    status = secret_tool.overall(p.get(KEY_STATUS) for p in found)
    seen: dict[tuple[Any, Any, Any], Place] = {}
    for p in found:
        seen.setdefault(
            (p["file"], p["line"], p["commit"]), {k: v for k, v in p.items() if k != KEY_STATUS}
        )
    places = list(seen.values())
    if in_scope is not None:
        places = [p for p in places if in_scope(str(p["file"]))] or places
    places.sort(key=lambda p: (str(p["file"]), p["line"] or 0))
    places.sort(key=lambda p: str(p.get("date") or ""), reverse=True)
    places.sort(key=lambda p: p.get("in_newest_commit") is not True)
    state = _worst(places)
    severity, summary, fix, checked = _text(rule, state, [str(p["file"]) for p in places], status)
    primary = {k: v for k, v in places[0].items() if k not in ("in_newest_commit", "note")}
    evidence: dict[str, Any] = {"rule": rule, **primary}
    if state is not None:
        evidence["in_newest_commit"] = state
    evidence["places"] = places if cap is None else places[:cap]
    evidence["places_count"] = len(places)
    evidence |= shared_note(places)
    evidence |= checked
    where = primary["file"] if len(places) == 1 else f"{len(places)} places"
    return FindingIn(
        check_id=f"code.secret.{rule}",
        category=Category.code,
        severity=severity,
        title=f"A {rule} was committed in {where}",
        location=f"{repo}#key:{key_id}",
        summary=summary,
        evidence=evidence,
        fix=fix,
    )


def gitleaks_findings(
    report: list[dict[str, Any]],
    repo: str,
    in_head: list[bool | None] | None = None,
    skips: list[str | None] | None = None,
    key_ids: list[str | None] | None = None,
    in_scope: Callable[[str], bool] | None = None,
    cap: int | None = MAX_PLACES,
    notes: list[str | None] | None = None,
    checked: bool = False,
) -> list[FindingIn]:
    """One finding per leaked key. All three lists are per leak, from secret_head. in_head says
    whether the key is still in the newest commit; None or missing keeps the "couldn't tell"
    text. A leak with a reason in skips (public key, placeholder, name) is not a secret and gets
    no finding. key_ids names each leak's key: leaks of one rule with the same id are one
    finding; a leak with no id is its own. in_scope says whether a file is in the scan scope.
    cap is how many places a finding lists (None: all, for a caller that cuts with cap_places
    once it has matched them against stored rows). notes is secret_triage.value_note per leak:
    a key whose every place has the same note carries it as evidence["value_note"]. checked:
    the scan asked each key's service whether it still works, and the report says what it
    answered (secret_tool.key_status)."""
    out: list[FindingIn | tuple[str, str]] = []
    groups: dict[tuple[str, str], list[Place]] = {}
    for i, leak in enumerate(report):
        rule = leak["RuleID"]
        if skips and i < len(skips) and skips[i]:
            continue
        state = in_head[i] if in_head and i < len(in_head) else None
        place = _place(leak, repo, state, notes[i] if notes and i < len(notes) else None, checked)
        key_id = key_ids[i] if key_ids and i < len(key_ids) else None
        if key_id is None:
            out.append(_alone(rule, repo, place))
            continue
        if (rule, key_id) not in groups:
            out.append((rule, key_id))
        groups.setdefault((rule, key_id), []).append(place)
    return [
        f if isinstance(f, FindingIn) else _one_key(*f, repo, groups[f], in_scope, cap) for f in out
    ]


def cap_places(findings: list[FindingIn], cap: int = MAX_PLACES) -> list[FindingIn]:
    """The findings with each one's list of places cut to cap; places_count keeps the number."""
    out = []
    for f in findings:
        places = f.evidence.get("places")
        if isinstance(places, list) and len(places) > cap:
            f = f.model_copy(update={"evidence": {**f.evidence, "places": places[:cap]}})
        out.append(f)
    return out


def gitleaks_cmd(root: str, commits: str | None = None, validate: bool = False) -> list[str]:
    """--redact: the secret itself is never read back. commits (a git range, base..head) keeps
    it to the commits a change added; without it the whole history is read. The program and its
    arguments are secret_tool's (Betterleaks, or gitleaks); the name is from when gitleaks was
    the only one. validate: also ask each key's service whether it still works."""
    return secret_tool.git_cmd(root, commits, validate)


def gitleaks_step(
    repo: str,
    repo_dir: Path,
    left_out: dict[str, int] | None = None,
    in_scope: Callable[[str], bool] | None = None,
    cap: int | None = MAX_PLACES,
    checked: bool = False,
) -> Callable[[str], list[FindingIn]]:
    """left_out, when given, gets a count per reason of the matches judged not to be secrets.
    checked: the command asked each key's service whether it still works (gitleaks_cmd's
    validate, with a program that can: secret_tool.can_validate)."""

    def parse(raw: str) -> list[FindingIn]:
        report = secret_head.in_order(json.loads(raw or "[]"))
        read = secret_head.read_all(repo_dir, report)
        skips = [r.not_secret for r in read]
        for reason in skips:
            if reason and left_out is not None:
                left_out[reason] = left_out.get(reason, 0) + 1
        return gitleaks_findings(
            report,
            repo,
            [r.in_head for r in read],
            skips,
            [r.key_id for r in read],
            in_scope,
            cap,
            [r.note for r in read],
            checked,
        )

    return parse
