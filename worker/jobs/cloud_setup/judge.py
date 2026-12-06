"""Trivy's Dockerfile findings, judged against what we read in the same file. Trivy reads a
Dockerfile line by line; it doesn't know which stage ships, that `FROM build_${TARGETARCH}` names
an earlier stage, or that a file only builds a package. A finding of its that our own reading
contradicts is taken out; one about a stage we can't place stays, rated info, and says so.
Uses: .dockerfile, worker.jobs.code_config (rule numbers), core.codes.cloud_setup, core.findings.
Used by: worker.jobs.cloud_setup.
"""

from core.codes.cloud_setup import CONTAINER, TRIVY_SAME
from core.findings import FindingIn, Severity
from worker.jobs.cloud_setup import dockerfile
from worker.jobs.cloud_setup.model import Place
from worker.jobs.code_config import dockerfile_rule

# Our checks that are about the stage that ships.
ABOUT_SHIPPED = (dockerfile.ROOT, dockerfile.NO_HEALTHCHECK)
UNSURE = (
    " We couldn't tell which stage of this file is the one that ships: this is about its last "
    "stage."
)
# Trivy's rules about what is left in an image (package caches, install flags): they only matter
# in the stage that ships.
IMAGE_CONTENT = frozenset({15, 17, 19, 20, 21, 25, 29})


def _stays(
    f: FindingIn, rule: int, rel: str, doc: dockerfile.Dockerfile, ours: dict[str, list[Place]]
) -> bool:
    line = f.evidence.get("line")
    at = doc.stage_at(line) if isinstance(line, int) else None
    if rule in TRIVY_SAME:
        kind = TRIVY_SAME[rule].removeprefix(CONTAINER)
        if kind != dockerfile.UNPINNED:
            return bool(ours[kind])
        # "No tag" on a FROM that names an earlier stage, or holds a variable with no default.
        stage = doc.stages[at] if at is not None and doc.stages[at].line == line else None
        return stage is None or (stage.parent is None and bool(stage.image))
    if rule in IMAGE_CONTENT:
        if dockerfile.purpose(rel, doc) == dockerfile.BUILD:
            return False
        shipped, sure = dockerfile.target(doc)
        return at is None or not sure or doc.stages[at] in doc.chain(shipped)
    return True


def trivy(
    findings: list[FindingIn],
    rel: str,
    doc: dockerfile.Dockerfile,
    ours: dict[str, list[Place]],
    sure: bool,
) -> None:
    """Take Trivy's findings for the Dockerfile `rel` that our reading contradicts out of
    `findings`, in place. `ours` is what dockerfile.checks found there; `sure` is whether we
    could tell which stage ships (when not, root and health check stay as info)."""
    if not doc.stages:
        return
    kept = []
    for f in findings:
        rule = None
        if f.check_id.startswith("code.config.") and f.evidence.get("file") == rel:
            rule = dockerfile_rule(str(f.evidence.get("rule") or ""))
        if rule is not None and not _stays(f, rule, rel, doc, ours):
            continue
        if rule in (2, 26) and not sure:
            f.severity = Severity.info
            f.summary = (f.summary or "") + UNSURE
        kept.append(f)
    findings[:] = kept
