"""GitHub repo settings as findings: turns one repo's row from github.py (each part on, off,
unavailable or needs_permission) into a finding per part that is off. Security updates are named
only when Dependabot alerts are on, and push protection only when secret scanning is, so one
switch that's off is one finding.

Uses: worker.jobs.cloud.base. Used by: worker.jobs.cloud.github.
"""

from typing import Any

from core.findings import FindingIn, Severity
from worker.jobs.cloud.base import finding

OFF, ON = "off", "on"
# The end of every check id here, before the repo's name.
KINDS = (
    "branch_unprotected",
    "dependabot_alerts_off",
    "dependabot_updates_off",
    "secret_scanning_off",
    "push_protection_off",
    "code_scanning_off",
)


def for_repo(row: dict[str, Any]) -> list[FindingIn]:
    repo, branch, parts = str(row["repo"]), str(row["branch"]), row["parts"]
    place = f"github:{repo}"
    out: list[FindingIn] = []
    if parts["branch_protection"] == OFF:
        out.append(
            finding(
                f"cloud.github.branch_unprotected.{repo}",
                Severity.info,
                f"{repo}: the branch {branch} isn't protected",
                place,
                "Anyone who can push can rewrite its history or delete it, and a change can "
                "land without a pull request.",
                "In the repo's Settings, Rules, Rulesets, add a ruleset for the default branch "
                "that blocks force pushes and deletion.",
                {"branch": branch},
            )
        )
    if parts["dependabot_alerts"] == OFF:
        out.append(
            finding(
                f"cloud.github.dependabot_alerts_off.{repo}",
                Severity.medium,
                f"{repo} has Dependabot alerts off",
                place,
                "GitHub isn't telling you when a package this repo uses gets a known security "
                "hole.",
                "In the repo's Settings, Advanced Security, turn on Dependabot alerts. It's "
                "free on every repo.",
            )
        )
    elif parts["dependabot_alerts"] == ON and parts["dependabot_updates"] == OFF:
        out.append(
            finding(
                f"cloud.github.dependabot_updates_off.{repo}",
                Severity.info,
                f"{repo} has Dependabot security updates off",
                place,
                "Dependabot alerts you about a package with a known hole but doesn't open the "
                "pull request that updates it.",
                "In the repo's Settings, Advanced Security, turn on Dependabot security "
                "updates. It's free on every repo.",
            )
        )
    if parts["secret_scanning"] == OFF:
        out.append(
            finding(
                f"cloud.github.secret_scanning_off.{repo}",
                Severity.medium,
                f"{repo} has secret scanning off",
                place,
                "GitHub isn't looking for keys and tokens committed to this public repo, where "
                "anyone can read them.",
                "In the repo's Settings, Advanced Security, turn on secret scanning. It's free "
                "on public repos.",
            )
        )
    elif parts["secret_scanning"] == ON and parts["push_protection"] == OFF:
        out.append(
            finding(
                f"cloud.github.push_protection_off.{repo}",
                Severity.info,
                f"{repo} has push protection off",
                place,
                "Secret scanning finds a key after it's pushed. Push protection would stop the "
                "push before the key is in the history.",
                "In the repo's Settings, Advanced Security, turn on push protection under "
                "secret scanning.",
            )
        )
    if parts["code_scanning"] == OFF:
        out.append(
            finding(
                f"cloud.github.code_scanning_off.{repo}",
                Severity.info,
                f"{repo} has no code scanning set up",
                place,
                "GitHub isn't checking this repo's code for security bugs on each push and "
                "pull request.",
                "In the repo's Settings, Advanced Security, set up code scanning with the "
                "default CodeQL setup.",
            )
        )
    return out
