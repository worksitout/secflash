"""Where the app runs, as far as the repo shows it; part of the code scan, for the Cloud page.
Reads hosting config files (vercel.json, netlify.toml, wrangler.toml, fly.toml, render.yaml),
Dockerfiles and compose files as text (SF-CLD-801 to 805 and 901 to 910; the scheduled routes of
a vercel.json are read in crons.py), and has Trivy read the base image the
shipped container is built on for known holes (SF-CLD-911, see images.py) and the images a
compose file runs by name, those that ship before development files', one tag per repository,
within one cap and time budget (what is left is counted, setup.images_left_out, and said in the
scan notes), and up to two newer tags of one to say how many
fewer they have. With deep image scans on (`deep`, the Settings
switch) the image's libraries count among those holes, and keys and risky settings inside the
image are one issue each per Dockerfile (SF-CLD-912 and 751, image_deep.py); what the reads cost
(time, peak memory) is kept in the result. One issue per kind per
file, lines in the evidence, never a key's value.

Trivy's config scan already runs in the code scan and covers Dockerfiles, Terraform,
CloudFormation, Helm and Kubernetes files. Where one of its Dockerfile rules says what a check
here says (no fixed version, root, no health check), its finding stays, keeps its check_id and
code and takes our plain words, and ours for that file is left out: one row per problem. A
Trivy Dockerfile finding that our reading of the file contradicts (a stage that doesn't ship, a
file that only builds a package, FROM an earlier stage) is taken out (judge.py).
A file that couldn't be read keeps its old issues open; so does an image that wasn't read, and
an image read the plain way keeps its key and setting issues open (only a deep read can say).
A compose file or Dockerfile that is for local development or tests only (dev_files.py) keeps its
issues, marked `dev_setup` in the evidence: confidence reads that as weak. Its base image is read
after the ones that ship.
Uses: .compose, .dev_files, .dockerfile, .hosting, .image_deep, .image_issues, .images, .judge,
.model,
core.codes, core.findings, core.repo_scope, worker.jobs.repo_scan (file caps).
Used by: worker.jobs.code_scan, tests/test_cloud_setup_*.py.
"""

import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.codes import resolve
from core.codes.cloud_setup import COMPOSE, CONTAINER, HOSTING, IMAGE, TRIVY_SAME
from core.findings import FindingIn, Severity
from core.repo_scope import path_in_scope
from worker.jobs.cloud_setup import (
    compose,
    dev_files,
    dockerfile,
    hosting,
    image_deep,
    image_issues,
    images,
    judge,
)
from worker.jobs.cloud_setup.model import Place, finding
from worker.jobs.repo_scan import SKIP_DIRS, read_small, storable

MAX_FILES = 40
PREFIXES = (HOSTING, CONTAINER, COMPOSE, IMAGE)
_TRIVY_RULE = re.compile(r"^code\.config\.DS-?0*(\d+)$")
MEDIUM, INFO = Severity.medium, Severity.info
# kind: (severity, what the issue says; {what} is the places found)
HOSTING_TEXT = {
    hosting.CORS: (INFO, "Access-Control-Allow-Origin is * for: {what}."),
    hosting.SECRET: (MEDIUM, "A key or password is written in as a value: {what}."),
    hosting.FLY_HTTP: (MEDIUM, "force_https isn't true for: {what}."),
    hosting.RENDER_DB: (MEDIUM, "ipAllowList has an entry for every address: {what}."),
    hosting.CRON: (MEDIUM, "Scheduled routes with no secret check in their code: {what}."),
}
CONTAINER_TEXT = {
    dockerfile.UNPINNED: (MEDIUM, "FROM has no tag, or the tag latest: {what}."),
    dockerfile.ROOT: (MEDIUM, "The stage that ships runs as root: {what}."),
    dockerfile.SECRET: (MEDIUM, "A key or password is set with ENV or ARG: {what}."),
    dockerfile.ADD_URL: (MEDIUM, "ADD downloads from {what} with no --checksum."),
    dockerfile.NO_HEALTHCHECK: (INFO, "The stage that ships has no HEALTHCHECK line."),
}
COMPOSE_TEXT = {
    compose.PRIVILEGED: (MEDIUM, "privileged: true on {what}."),
    compose.SOCKET: (MEDIUM, "/var/run/docker.sock is mounted into {what}."),
    compose.DB_PORT: (MEDIUM, "Published with no address in front of the port: {what}."),
    compose.NO_MEMORY: (INFO, "No mem_limit and no deploy.resources.limits.memory on: {what}."),
    compose.IMAGE: (MEDIUM, "No tag, or the tag latest: {what}."),
}


@dataclass
class SetupScan:
    findings: list[FindingIn] = field(default_factory=list)
    status: str = ""  # what happened, for the scanners list
    data: dict[str, Any] = field(default_factory=dict)  # for the Cloud page, kept in the result
    unread: set[str] = field(default_factory=set)  # files left out or not readable
    images_unread: set[str] = field(default_factory=set)  # Dockerfiles whose base wasn't read
    # Dockerfiles whose base was read the plain way: the switch is off, or the deep read failed.
    images_plain: set[str] = field(default_factory=set)
    images_status: str = ""  # what the image reads cost, for the scanners list
    images_left: list[str] = field(default_factory=list)  # not read: the cap or the time ran out
    images_capped: bool = False  # some image was left out by images.MAX_IMAGES
    images_timed_out: bool = False  # some image was left out by images.BUDGET

    def keep_open(self, check_id: str, evidence: dict[str, Any] | None) -> bool:
        """Whether an open issue of ours this scan didn't report must stay open."""
        if not check_id.startswith(PREFIXES):
            return False
        file = (evidence or {}).get("file")
        if check_id in image_deep.CHECKS and file in self.images_plain:
            return True
        return file in self.unread or (check_id.startswith(IMAGE) and file in self.images_unread)


def find_files(root: Path, include: list[str], exclude: list[str]) -> list[str]:
    """Hosting config files, Dockerfiles and compose files in scope, repo-relative. Symlinked
    folders are never followed."""
    out = []
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            rel = (Path(folder) / name).relative_to(root).as_posix()
            ours = hosting.host_of(rel) or dockerfile.is_dockerfile(rel) or compose.is_compose(rel)
            if ours and storable(rel) and path_in_scope(rel, include, exclude):
                out.append(rel)
    return out


def trivy_rules(findings: list[FindingIn]) -> dict[str, set[int]]:
    """Per file, the numbers of Trivy's Dockerfile rules this scan reported (DS-0002 is 2)."""
    out: dict[str, set[int]] = {}
    for f in findings:
        rule = _TRIVY_RULE.match(f.check_id)
        if rule:
            out.setdefault(str(f.evidence.get("file", "")), set()).add(int(rule[1]))
    return out


def reword(findings: list[FindingIn]) -> None:
    """Trivy's Dockerfile findings that say what one of our checks says take our words, in place.
    Their check_id, location and code stay, so no issue closes and opens over it."""
    for f in findings:
        rule = _TRIVY_RULE.match(f.check_id)
        ours = TRIVY_SAME.get(int(rule[1])) if rule else None
        if ours is None:
            continue
        code = resolve(ours, "code")
        f.title = f"{code.name}: {f.evidence.get('file', '')}"
        if code.preset:
            f.summary = code.preset.why
            f.fix = " ".join(code.preset.steps)


def _hosting(
    rel: str, text: str, repo: str, sha: str, out: SetupScan, root: Path
) -> dict[str, Any] | None:
    doc = hosting.load(rel, text)
    if doc is None:
        return None
    seen = hosting.read(rel, text, doc, root)
    found = 0
    for kind, places in seen.found.items():
        if places:
            severity, summary = HOSTING_TEXT[kind]
            out.findings.append(finding(HOSTING + kind, rel, places, repo, sha, severity, summary))
            found += 1
    return {
        "file": rel,
        "host": hosting.host_of(rel),
        "headers": seen.headers,
        "crons": seen.crons,
        "found": found,
    }


def _dockerfile(
    rel: str, text: str, repo: str, sha: str, out: SetupScan, trivy: list[FindingIn]
) -> tuple[dict[str, Any], dockerfile.Dockerfile]:
    """Our checks on one Dockerfile. `trivy` is the code scan's findings: Trivy's own for this
    file are judged against what we read first (judge.trivy), and where one of them stays and
    says what a check of ours says, ours is left out."""
    doc = dockerfile.parse(text)
    places_by_kind = dockerfile.checks(text, doc, rel)
    sure = not doc.stages or dockerfile.target(doc)[1]
    judge.trivy(trivy, rel, doc, places_by_kind, sure)
    same = {TRIVY_SAME[n] for n in trivy_rules(trivy).get(rel, ()) if n in TRIVY_SAME}
    found = 0
    for kind, places in places_by_kind.items():
        if places and CONTAINER + kind not in same:
            severity, summary = CONTAINER_TEXT[kind]
            if not sure and kind in judge.ABOUT_SHIPPED:
                severity, summary = INFO, summary + judge.UNSURE
            row = finding(CONTAINER + kind, rel, places, repo, sha, severity, summary)
            out.findings.append(row)
            found += 1
    data: dict[str, Any] = {"file": rel, "stages": len(doc.stages), "found": found}
    purpose = dockerfile.purpose(rel, doc)
    return (data | {"purpose": purpose} if purpose else data), doc


def _compose(rel: str, text: str, repo: str, sha: str, out: SetupScan) -> dict[str, Any] | None:
    services = compose.load(text)
    if services is None:
        return None
    found = 0
    for kind, places in compose.checks(text, services).items():
        if places:
            severity, summary = COMPOSE_TEXT[kind]
            out.findings.append(finding(COMPOSE + kind, rel, places, repo, sha, severity, summary))
            found += 1
    return {"file": rel, "services": len(services), "found": found}


def _read_image(image: str, scratch: Path, left: int, deep: bool) -> tuple[dict[str, Any], int]:
    """One image's row and how many extra reads its newer tags took. A row whose deep read fell
    back to the plain one has its newer tags read the plain way too: like with like."""
    if deep:
        row = images.scan_image(image, scratch, images.DEEP)
    else:
        row = images.scan_image(image, scratch)
    used = 0
    if row["state"] == "scanned" and row["packages"] and left > 0:
        if row.get("deep"):
            row["newer"], used = images.compare(row, image, scratch, left, deep=True)
        else:
            row["newer"], used = images.compare(row, image, scratch, left)
    return row, used


def _cost_note(
    rows: dict[str, dict[str, Any]], extra: int, deep: bool, cost: dict[str, Any]
) -> str:
    """What the image reads cost, in one line for the scanners list."""
    reads = sum(r["state"] in ("scanned", "failed") for r in rows.values()) + extra
    if not reads:
        return ""
    memory = ""
    if "peak_mb" in cost:
        memory = f", Trivy's peak memory {cost['peak_mb']} MB"
    elif "peak_mb_under" in cost:
        memory = f", Trivy's peak memory under {cost['peak_mb_under']} MB"
    return (
        f"ran: {reads} read{'s' if reads != 1 else ''}"
        f"{' with libraries, keys and settings' if deep else ''}, {cost['seconds']} s{memory}"
    )


# (file, line, image as filled in, image as written, where, the compose service or "")
Named = tuple[str, int, str, str, str, str]


def _images(
    docs: list[tuple[str, dockerfile.Dockerfile]],
    repo: str,
    sha: str,
    work: Path,
    out: SetupScan,
    deep: bool = False,
    composed: list[Named] | None = None,
    dev: set[str] | frozenset[str] = frozenset(),
) -> list[dict[str, Any]]:
    """One row per Dockerfile whose shipped container is built on an image, and one per image a
    compose file runs by name (composed): read, or why not. What ships is read first: the
    shipped bases and service images of files that aren't for development (dev), then those of
    development files. The same image named twice is read once, and one tag per repository (a
    second tag of node is not read). images.MAX_IMAGES caps the reads and images.BUDGET their
    time; what is left is a "skipped" row with its reason, counted in out.images_left. Images
    with holes, in order, also get newer tags read for comparison until images.MAX_NEWER extra
    reads are used up."""
    rows: list[dict[str, Any]] = []
    read: dict[str, dict[str, Any]] = {}
    repos: dict[str, str] = {}  # repository -> the image read for it
    scratch = work / "images"
    left = images.MAX_NEWER
    started, before = time.monotonic(), images.children_peak_kb()
    named: list[Named] = []
    for rel, doc in docs:
        base = dockerfile.shipped_base(doc, rel)
        if base is not None:
            stage, where = base
            named.append((rel, stage.line, stage.image, stage.raw, where, ""))
    todo = sorted([*named, *(composed or [])], key=lambda n: n[0] in dev)  # stable
    for rel, line, image, raw, where, service in todo:
        key = image or raw
        repo_key = images.repository(image)
        if key not in read:
            reads = sum(r["state"] in ("scanned", "failed") for r in read.values())
            skip = ""
            if repo_key is None:
                pass  # refused before any request (scan_image says why): costs nothing
            elif repo_key in repos:
                skip = images.SAME_REPO.format(image=repos[repo_key])
            elif reads >= images.MAX_IMAGES:
                skip = images.TOO_MANY
            elif time.monotonic() - started >= images.BUDGET:
                skip = images.TIME_UP
            if skip:
                read[key] = {"image": key, "state": "skipped", "reason": skip}
            else:
                scratch.mkdir(exist_ok=True)
                spare = left if time.monotonic() - started < images.BUDGET else 0
                read[key], used = _read_image(image, scratch, spare, deep)
                left -= used
                if not image:
                    read[key]["image"] = raw
                if repo_key and read[key]["state"] != "refused":
                    repos[repo_key] = str(read[key]["image"])
        row = {**read[key], "file": rel, "line": line, "stage": where}
        if service:
            row["service"] = service
        rows.append(row)
        if row["state"] != "scanned":
            out.images_unread.add(rel)
            continue
        if not row.get("deep") or row.get("deep_failed"):
            out.images_plain.add(rel)
        out.findings += image_issues.issues(row, repo, sha)
    # Not read for the cap or the time, never silently: counted, named and given a reason. A
    # second tag of a repository that was read is not "left out", its repository was read.
    why = {key: r.get("reason") for key, r in read.items()}
    out.images_left = [
        str(read[k]["image"]) for k, w in why.items() if w in (images.TOO_MANY, images.TIME_UP)
    ]
    out.images_capped = images.TOO_MANY in why.values()
    out.images_timed_out = images.TIME_UP in why.values()
    cost = images.cost(started, before)
    out.images_status = _cost_note(read, images.MAX_NEWER - left, deep, cost)
    if out.images_status:
        out.data["image_reads"] = {"deep": deep, **cost}
    return rows


def left_out_why(out: SetupScan) -> str:
    """Why images were left out, in a few words: the cap, the time, or both."""
    cap = f"at most {images.MAX_IMAGES} are read a scan"
    time_up = f"the {images.BUDGET // 60} minutes for image reads ran out"
    reasons = [cap] if out.images_capped else []
    if out.images_timed_out:
        reasons.append(time_up)
    return " and ".join(reasons) or cap


def scan(
    root: Path,
    repo: str,
    sha: str,
    include: list[str],
    exclude: list[str],
    found: list[FindingIn],
    work: Path,
    deep: bool = False,
) -> SetupScan:
    """Read the repo's setup files and its base images. `found` is what the code scan has so far:
    Trivy's Dockerfile findings in it are reworded in place and keep ours from doubling them.
    `deep`: the Settings switch for deep image scans; off, images are read as before it."""
    out = SetupScan()
    reword(found)
    files = find_files(root, include, exclude)
    hosts: list[dict[str, Any]] = []
    dockerfiles: list[dict[str, Any]] = []
    composes: list[dict[str, Any]] = []
    docs: list[tuple[str, dockerfile.Dockerfile]] = []
    composed: list[Named] = []
    texts = {rel: read_small(root / rel) for rel in files[:MAX_FILES]}
    dev = dev_files.find({rel: text for rel, text in texts.items() if text is not None})
    for rel in files:
        text = texts.get(rel)
        row: dict[str, Any] | None = None
        if text is None:
            pass
        elif hosting.host_of(rel):
            row = _hosting(rel, text, repo, sha, out, root)
            hosts += [row] if row else []
        elif dockerfile.is_dockerfile(rel):
            row, doc = _dockerfile(rel, text, repo, sha, out, found)
            dockerfiles.append(row)
            docs.append((rel, doc))
        else:
            row = _compose(rel, text, repo, sha, out)
            composes += [row] if row else []
            services = compose.load(text) if row else None
            for name, line, image in compose.images(text, services or {}):
                composed.append((rel, line, image, image, f"service {name}", name))
        if row is None:
            out.unread.add(rel)
    # The images that ship are read first, development files' after (_images orders them).
    rows = _images(docs, repo, sha, work, out, deep, composed, set(dev))
    reads = out.data.pop("image_reads", None)
    for f in [*out.findings, *found]:
        why = dev.get(str(f.evidence.get("file") or ""))
        if why and f.check_id.startswith((*PREFIXES, "code.config.")):
            f.evidence["dev_setup"] = why
    out.data = {
        "hosting": hosts,
        "dockerfiles": dockerfiles,
        "compose": composes,
        "images": rows,
        "unread": sorted(out.unread),
        # What reading the base images cost: seconds, Trivy's peak memory, deep or not.
        **({"image_reads": reads} if reads else {}),
        # Images left out by the cap or the time (core.scan_notes says so on the scan).
        **(
            {
                "images_left_out": {
                    "count": len(out.images_left),
                    "images": out.images_left[:10],
                    "why": left_out_why(out),
                }
            }
            if out.images_left
            else {}
        ),
    }
    read = len(files) - len(out.unread)
    skipped = f", {len(out.unread)} not readable" if out.unread else ""
    scanned = sum(r["state"] == "scanned" for r in rows)
    kind = "images" if any(r.get("service") for r in rows) else "base images"
    tail = f", {scanned} of {len(rows)} {kind} read" if rows else ""
    if out.images_left:
        n = len(out.images_left)
        tail += f" ({n} more image{'s' if n != 1 else ''} not read: {left_out_why(out)})"
    out.status = (
        f"ran: {read} file{'s' if read != 1 else ''}{skipped}, {len(out.findings)} found{tail}"
        if files
        else "no setup files"
    )
    return out


__all__ = ["Place", "SetupScan", "scan"]
