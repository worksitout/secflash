"""Trivy's config scan (Dockerfile, compose, Kubernetes, Terraform) turned into findings. Trivy
rates a rule by how sure it is that the file breaks it, not by what follows: a Dockerfile rule
(DS-...) is medium at most here, and its style, build-correctness and image-size rules are info.
Which stage of a Dockerfile a finding is about is judged later (worker.jobs.cloud_setup.judge).
Uses: core.findings. Used by: worker.jobs.code_scan (which re-exports trivy_findings), tests.
"""

import re
from typing import Any

from core.findings import SEVERITY_RANK, Category, FindingIn, Severity

TRIVY_SEVERITY = {
    "CRITICAL": Severity.critical,
    "HIGH": Severity.medium,
    "MEDIUM": Severity.medium,
    "LOW": Severity.info,
}
_DOCKERFILE_RULE = re.compile(r"^DS-?0*(\d+)$")
# Dockerfile rules about style, a build that would fail, or image size: ADD where COPY would do,
# COPY --from the same stage, several ENTRYPOINT or CMD lines, ports out of range, a relative
# WORKDIR, a COPY target without a slash, duplicate stage names, `cd` in RUN, wget and curl
# both used, package caches not cleaned, apt-get without -y or with recommends, MAINTAINER,
# several HEALTHCHECK lines, dist-upgrade. None of them is a way in.
DOCKERFILE_LINT = frozenset(
    {5, 6, 7, 8, 9, 11, 12, 13, 14, 15, 16, 17, 19, 20, 21, 22, 23, 24, 25, 29, 30}
)


def dockerfile_rule(rule_id: str) -> int | None:
    """The number of one of Trivy's Dockerfile rules (DS-0029 is 29); None for any other rule."""
    found = _DOCKERFILE_RULE.match(rule_id)
    return int(found[1]) if found else None


def severity(rule_id: str, trivy: str) -> Severity:
    rated = TRIVY_SEVERITY.get(trivy, Severity.info)
    rule = dockerfile_rule(rule_id)
    if rule is None:
        return rated
    if rule in DOCKERFILE_LINT:
        return Severity.info
    return min(rated, Severity.medium, key=SEVERITY_RANK.__getitem__)


def trivy_findings(report: dict[str, Any], repo: str) -> list[FindingIn]:
    out = []
    for result in report.get("Results") or []:
        target = result.get("Target", "")
        for m in result.get("Misconfigurations") or []:
            if m.get("Status") != "FAIL":
                continue
            out.append(
                FindingIn(
                    check_id=f"code.config.{m['ID']}",
                    category=Category.code,
                    severity=severity(str(m["ID"]), m.get("Severity", "")),
                    title=f"{target}: {m.get('Title', m['ID'])}",
                    location=f"{repo}/{target}",
                    summary=m.get("Description") or m.get("Message") or "",
                    evidence={
                        "file": target,
                        "rule": m["ID"],
                        "message": m.get("Message"),
                        "line": (m.get("CauseMetadata") or {}).get("StartLine"),
                        "link": m.get("PrimaryURL"),
                    },
                    fix=m.get("Resolution") or m.get("Message") or "",
                )
            )
    return out
