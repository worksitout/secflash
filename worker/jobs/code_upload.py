"""The code scan's files from a repo zip a person uploaded, in place of a clone. The zip is
unpacked by worker.jobs.uploads (never run, never installed) and deleted at once; the scanners
then read the tree like any clone. An upload has no git history and no GitHub page, so:
- Betterleaks (or gitleaks: worker.jobs.secret_tool) reads the files as they are (`dir`), still
  with --redact, and with key checks on asks each key's service whether it works; a key that was
  deleted in an earlier commit can't be seen, and the result says so. Matches get the same
  triage as a clone's (placeholders, public keys and names are left out and counted) and one
  finding per key, told apart by the key's id and not by its line;
- findings carry no link to GitHub;
- nothing here moves the app's last scanned commit, so commit triggers never apply.

Uses: worker.jobs.uploads.session, worker.jobs.code_source, core.findings, core.uploads.
Used by: worker.jobs.code_scan (run_code_scan, when the job carries an upload),
worker.jobs.code_archive (the same secret scan of files with no history).
"""

import contextlib
import json
from pathlib import Path
from typing import Any

from app.models import App
from core.findings import SEVERITY_RANK, Category, FindingIn, Severity
from core.uploads import REPO_ZIP, ZIP_CODE
from worker.jobs import code_secrets, secret_head, secret_tool, secret_triage
from worker.jobs.base import JobContext
from worker.jobs.code_source import InScope, SecretStep, Source
from worker.jobs.uploads import session

LABEL = ZIP_CODE
Place = dict[str, Any]  # file, line and maybe note: an upload has no commit, date or link
NO_HISTORY = (
    "An uploaded zip has no git history: keys deleted in earlier commits can't be seen, and "
    "scans on new commits and pull request reviews don't apply."
)
LEAK_SUMMARY = (
    "It is in this file of the uploaded code. An upload has no git history, so we can't say "
    "whether it was also committed earlier."
)
GENERIC_NOTE = (
    " The rule is a generic pattern, so it may not be a real key: check it before rotating."
)
LEAK_FIX = (
    "Rotate it: revoke it at the service that issued it and create a new one. Then remove it "
    "from the file and keep secrets out of the code (environment variables or a secrets manager)."
)


def gitleaks_dir_cmd(root: str, validate: bool = False) -> list[str]:
    """The files as they are, no git. --redact: the secret itself is never read back. The
    program and its arguments are secret_tool's (Betterleaks, or gitleaks). validate: also ask
    each key's service whether it still works."""
    return secret_tool.dir_cmd(root, validate)


def rel_file(raw: str, root: Path) -> str:
    """gitleaks names a file by its path on disk; findings name it inside the tree."""
    path = Path(raw)
    with contextlib.suppress(ValueError, OSError):
        path = path.resolve().relative_to(root.resolve())
    return path.as_posix()


def secret_findings(
    report: list[dict[str, Any]],
    label: str,
    root: Path,
    left_out: dict[str, int] | None = None,
    summary: str = LEAK_SUMMARY,
    in_scope: InScope | None = None,
    checked: bool = False,
) -> list[FindingIn]:
    """One finding per leaked key in the files, as for a clone (worker.jobs.code_secrets):
    matches of one rule whose key has the same id (secret_head.read_in_files: an HMAC, never
    the key) are one finding at "<label>#key:<id>" that lists its places, so a commit that
    moves the line leaves the finding what it was. A match whose key couldn't be read back
    stays its own finding, named by file and line. Only the rule, the file and the line are
    kept. The same triage as for a clone (worker.jobs.secret_triage): a public key, a
    placeholder or a name is left out and counted in left_out, and the generic rule never goes
    above medium. Matches are taken by file and line (Betterleaks writes them in no fixed order)
    and read up to secret_head.MAX_READ_IN_FILES, so a key's finding is the same each scan: one
    key in several files is one finding with its places. checked: the scan asked each key's
    service whether it still works; the finding then says what it answered, and a key that
    works is critical (code_secrets.with_status)."""
    status = code_secrets.KEY_STATUS
    out: list[FindingIn | tuple[str, str]] = []
    groups: dict[tuple[str, str], list[Place]] = {}
    read = 0
    for leak in secret_head.in_order(report):
        rule, file = str(leak["RuleID"]), rel_file(str(leak["File"]), root)
        by_name = secret_triage.by_file(rule, file)
        if by_name is None and read < secret_head.MAX_READ_IN_FILES:
            read += 1
            got = secret_head.read_in_files(root, {**leak, "File": file})
        else:
            got = secret_head.Read(None, by_name, None)
        if got.not_secret:
            if left_out is not None:
                left_out[got.not_secret] = left_out.get(got.not_secret, 0) + 1
            continue
        place: Place = {"file": file, "line": leak.get("StartLine")}
        if got.note:
            place["note"] = got.note
        if checked:
            place[status] = secret_tool.key_status(leak)
        if got.key_id is None:
            out.append(_finding(rule, f"{label}/{file}:{place['line']}", [place], summary, False))
            continue
        if (rule, got.key_id) not in groups:
            out.append((rule, got.key_id))
        groups.setdefault((rule, got.key_id), []).append(place)
    found = []
    for f in out:
        if isinstance(f, FindingIn):
            found.append(f)
            continue
        places = list({(p["file"], p["line"]): p for p in groups[f]}.values())
        if in_scope is not None:
            # As for a clone: places out of the scan scope go when another place is in scope.
            places = [p for p in places if in_scope(str(p["file"]))] or places
        places.sort(key=lambda p: (str(p["file"]), p["line"] or 0))
        found.append(_finding(f[0], f"{label}#key:{f[1]}", places, summary, True))
    return found


def _finding(rule: str, location: str, places: list[Place], summary: str, keyed: bool) -> FindingIn:
    """A key's finding. keyed: the key was read back, so the finding lists its places, also
    when there is one: app.services.finding_adopt then moves the row an older scan stored for
    that file and line onto the key, with its history, notes and status."""
    answered = secret_tool.overall(p.get(code_secrets.KEY_STATUS) for p in places)
    places = [{k: v for k, v in p.items() if k != code_secrets.KEY_STATUS} for p in places]
    files = [str(p["file"]) for p in places]
    generic = rule.startswith("generic")
    severity = Severity.medium if generic else Severity.critical
    # In documentation files a shape rule's match is an example, most likely: rated lower.
    cap = secret_triage.docs_level(rule) if all(map(secret_triage.in_docs, files)) else None
    if cap is not None:
        severity = min(severity, cap, key=SEVERITY_RANK.__getitem__)
    first = {k: v for k, v in places[0].items() if k != "note"}
    evidence: dict[str, Any] = {"rule": rule, **first, "history": False}
    if keyed:
        evidence |= {"places": places, "places_count": len(places)}
    evidence |= code_secrets.shared_note(places)
    text = summary + (GENERIC_NOTE if generic else "")
    text += secret_triage.DOCS_NOTE if cap is not None else ""
    severity, text, said = code_secrets.with_status(severity, text, answered)
    evidence |= said
    where = files[0] if len(places) == 1 else f"{len(places)} places"
    return FindingIn(
        check_id=f"code.secret.{rule}",
        category=Category.code,
        severity=severity,
        title=f"A {rule} is in {where}",
        location=location,
        summary=text,
        evidence=evidence,
        fix=LEAK_FIX,
    )


def without_links(value: Any, prefix: str) -> Any:
    """Evidence without what scanners write for a GitHub repo: links to a page that doesn't
    exist (any text starting with prefix) and the commit, which an upload doesn't have."""

    def link(v: Any) -> bool:
        return isinstance(v, str) and v.startswith(prefix)

    if isinstance(value, dict):
        kept = {k: v for k, v in value.items() if not link(v) and k != "commit"}
        return {k: without_links(v, prefix) for k, v in kept.items()}
    if isinstance(value, list):
        return [without_links(v, prefix) for v in value if not link(v)]
    return value


class UploadSource(Source):
    label = LABEL

    def __init__(self, ctx: JobContext) -> None:
        self.ctx = ctx
        self.taken: session.Taken | None = None

    def fetch(self, dest: Path) -> tuple[Path, str]:
        self.taken = session.take(self.ctx, dest, (REPO_ZIP,), single_top=True)
        return self.taken.tree.root, f"upload-{self.taken.upload.sha256[:12]}"

    def secret_step(
        self,
        root: Path,
        left_out: dict[str, int],
        in_scope: InScope | None = None,
        validate: bool = False,
    ) -> SecretStep:
        return (
            gitleaks_dir_cmd(str(root), validate),
            lambda raw: secret_findings(
                json.loads(raw or "[]"),
                self.label,
                root,
                left_out,
                in_scope=in_scope,
                checked=validate,
            ),
        )

    def tidy(self, findings: list[FindingIn]) -> list[FindingIn]:
        prefix = f"https://github.com/{self.label}/"
        return [
            f.model_copy(update={"evidence": without_links(f.evidence, prefix)}) for f in findings
        ]

    def result(self, ref: str) -> dict[str, Any]:
        taken = self.taken
        info: dict[str, Any] = {"history": False, "note": NO_HISTORY}
        if taken is not None:
            info |= {
                "id": taken.upload.id,
                "sha256": taken.upload.sha256,
                "files": taken.tree.files,
                "bytes": taken.tree.bytes,
                "left_out": taken.tree.notes(),
            }
        return {"repo": None, "branch": "", "commit": None, "upload": info}

    def saved(self, ctx: JobContext, app: App, ref: str) -> None:
        if self.taken is not None:
            session.done(ctx, self.taken.upload)
