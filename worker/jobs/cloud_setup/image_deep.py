"""What a deep read of a base image adds besides its libraries: keys Trivy matched in the image's
files or in its settings (environment variables and build history), and setup faults in those
settings. A key is kept as its kind and its place, never its value: Trivy's Match, Code and
Layer.CreatedBy fields can hold the line it sits on, so none of them is ever read here. One issue
per Dockerfile for keys and one for setup faults, never one per place. Root and a missing health
check in the image's settings are what the Dockerfile checks already report for the same file,
so they are kept on the row and raise no second issue.
Uses: core.codes, core.findings, worker.jobs.code_config (Trivy's Dockerfile rule numbers).
Used by: worker.jobs.cloud_setup (images.py, __init__.py), tests/test_cloud_setup_deep.py.
"""

import re
from typing import Any
from urllib.parse import quote

from core.codes import resolve
from core.codes.cloud_setup import IMAGE
from core.findings import SEVERITY_RANK, Category, FindingIn, Severity
from worker.jobs import code_config

KEYS, SETUP = f"{IMAGE}keys", f"{IMAGE}setup"
CHECKS = (KEYS, SETUP)  # only a deep read can say these are gone
MAX_PLACES = 20  # places kept per image; the count keeps the true number
MAX_FAULTS = 20
SETTINGS = "image settings"
# Trivy's Dockerfile rules (by number) that say what a Dockerfile check of ours says.
SAME_AS = {2: "root", 26: "no_healthcheck"}
LATEST_TAG, ENV_SECRET = 1, 31
# "Possible exposure of secret env "NAME" in ENV": the variable's name is the place.
_ENV_NAME = re.compile(r'secret env "([A-Za-z_][A-Za-z0-9_]{0,80})"')
_PUBLIC_KEY_NAME = re.compile(
    r"(?i)(^|_)(GPG|PGP|SIGNING|PUBLIC|PUB)_?KEYS?($|_)|FINGERPRINT|KEYSERVER"
)
# Trivy rates a key CRITICAL or HIGH when its shape belongs to one service or is a private key.
_STRONG = ("CRITICAL", "HIGH")


def _key_places(result: dict[str, Any], in_settings: bool) -> list[dict[str, Any]]:
    target = str(result.get("Target") or "")
    return [
        {
            "kind": str(found.get("Title") or found.get("RuleID") or "key")[:120],
            "rule": str(found.get("RuleID") or "")[:80],
            "file": SETTINGS if in_settings else target[:300],
            # A line in a file inside the image; the settings have no lines of their own.
            "line": 0 if in_settings else int(found.get("StartLine") or 0),
            "strong": str(found.get("Severity")) in _STRONG,
        }
        for found in result.get("Secrets") or []
    ]


def _setting(fault: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    """One failed Dockerfile rule on the image's settings: ("same", ...) when a Dockerfile check
    of ours says it, ("key", place) for a secret in ENV or a build argument, ("fault", row) for
    anything else that isn't about how the image's own Dockerfile was written."""
    rule_id = str(fault.get("ID") or "")
    rule = code_config.dockerfile_rule(rule_id)
    if fault.get("Status") != "FAIL" or rule is None:
        return None
    if rule in SAME_AS:
        return "same", {"kind": SAME_AS[rule]}
    if rule == ENV_SECRET:
        name = _ENV_NAME.search(str(fault.get("Message") or ""))
        # Official images (python, node, nginx...) keep the fingerprint of the public key their
        # downloads are checked against in ENV. It is public and no secret.
        if name and _PUBLIC_KEY_NAME.search(name[1]):
            return None
        place = {"kind": "Secret in ENV or a build argument", "rule": rule_id, "file": SETTINGS}
        return "key", place | {"line": 0, "strong": False, "name": name[1] if name else ""}
    if rule == LATEST_TAG or rule in code_config.DOCKERFILE_LINT:
        return None
    return "fault", {
        "rule": rule_id,
        "title": str(fault.get("Title") or rule_id)[:200],
        "severity": code_config.severity(rule_id, str(fault.get("Severity") or "")).value,
        "link": str(fault.get("PrimaryURL") or ""),
    }


def read(report: dict[str, Any]) -> dict[str, Any]:
    """What goes on the image's row: `keys` (how many, the worst grade, the first places) when
    any was matched, and `settings` (which Dockerfile checks the image's settings repeat, and
    its other setup faults) when there is anything to say. Trivy names the image itself as the
    target of what it found in the settings, and the file's path for what it found in a file."""
    image = str(report.get("ArtifactName") or "")
    places: list[dict[str, Any]] = []
    same: list[str] = []
    faults: dict[str, dict[str, Any]] = {}
    for result in report.get("Results") or []:
        places += _key_places(result, bool(image) and result.get("Target") == image)
        if result.get("Class") != "config":
            continue
        for fault in result.get("Misconfigurations") or []:
            kind, row = _setting(fault) or ("", {})
            if kind == "same":
                same.append(row["kind"])
            elif kind == "key":
                places.append(row)
            elif kind == "fault":
                faults.setdefault(row["rule"], row)
    seen = {(p["rule"], p["file"], p["line"], p.get("name", "")): p for p in places}
    places = list(seen.values())
    out: dict[str, Any] = {}
    if places:
        out["keys"] = {
            "count": len(places),
            "severity": "critical" if any(p["strong"] for p in places) else "medium",
            "places": [{k: v for k, v in p.items() if k != "strong"} for p in places[:MAX_PLACES]],
        }
    if same or faults:
        out["settings"] = {
            "same": sorted(set(same)),
            "faults": list(faults.values())[:MAX_FAULTS],
        }
    return out


def _where(place: dict[str, Any]) -> str:
    if place["file"] == SETTINGS:
        return f"{SETTINGS} ({place['name']})" if place.get("name") else SETTINGS
    return f"{place['file']}:{place['line']}" if place["line"] else str(place["file"])


def _evidence(row: dict[str, Any], repo: str, sha: str) -> dict[str, Any]:
    blob = f"https://github.com/{repo}/blob/{sha}/{quote(row['file'])}"
    return {
        "file": row["file"],
        "line": row["line"] or None,
        "image": row["image"],
        "commit": sha[:12],
        "link": f"{blob}#L{row['line']}" if row["line"] else blob,
    }


def _steps(check_id: str) -> str:
    code = resolve(check_id, "code")
    return " ".join(code.preset.steps) if code.preset else ""


def keys_finding(row: dict[str, Any], repo: str, sha: str) -> FindingIn:
    """One issue for every key matched in one Dockerfile's base image: critical when any has the
    shape of one service's key or is a private key, medium for the rest (as repo keys are)."""
    keys = row["keys"]
    n, file = keys["count"], row["file"]
    listed = "; ".join(f"{p['kind']} in {_where(p)}" for p in keys["places"][:5])
    more = f"; and {n - 5} more" if n > 5 else ""
    return FindingIn(
        check_id=KEYS,
        category=Category.code,
        severity=Severity(keys["severity"]),
        title=f"{row['image']}: {n} key{'s' if n != 1 else ''} inside the image ({file})",
        location=f"{repo}/{file}#base-image-keys",
        summary=f"The {row['stage']} of {file} is built on {row['image']}. "
        f"{n} place{'s' if n != 1 else ''} in it "
        f"{'matches' if n == 1 else 'match'} the shape of a key or password: {listed}{more}.",
        evidence=_evidence(row, repo, sha) | {"places_count": n, "places": keys["places"]},
        fix=_steps(KEYS),
    )


def setup_finding(row: dict[str, Any], repo: str, sha: str) -> FindingIn:
    """One issue for the setup faults in one Dockerfile's base image, graded by the worst."""
    faults = row["settings"]["faults"]
    n, file = len(faults), row["file"]
    worst = max((Severity(f["severity"]) for f in faults), key=SEVERITY_RANK.__getitem__)
    return FindingIn(
        check_id=SETUP,
        category=Category.code,
        severity=worst,
        title=f"{row['image']}: {n} risky setting{'s' if n != 1 else ''} in the image ({file})",
        location=f"{repo}/{file}#base-image-setup",
        summary=f"The {row['stage']} of {file} is built on {row['image']}, which was built with: "
        + "; ".join(f["title"] for f in faults)
        + ".",
        evidence=_evidence(row, repo, sha) | {"faults": faults},
        fix=_steps(SETUP),
    )
