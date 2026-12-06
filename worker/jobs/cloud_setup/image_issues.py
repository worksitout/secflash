"""The issues of one base or compose image that was read (cloud_setup.images): its known holes
with a fix (SF-CLD-911, one issue per Dockerfile or compose service, critical only when a hole is
being exploited, the fix naming a newer tag that was read and has fewer), and from a deep read its
keys and risky settings (image_deep).
Uses: core.codes, core.findings, .image_deep. Used by: worker.jobs.cloud_setup.
"""

from typing import Any
from urllib.parse import quote

from core.codes import resolve
from core.codes.cloud_setup import IMAGE
from core.findings import Category, FindingIn, Severity
from worker.jobs.cloud_setup import image_deep


def _image_severity(row: dict[str, Any]) -> Severity:
    """Like a package the app reaches through another (code_deps): critical only when a hole is
    being exploited. The image's system packages are mostly never run by the app."""
    if row["exploited"]:
        return Severity.critical
    return Severity.medium if row["severity"] in ("critical", "high") else Severity.info


_WORST_KEYS = ("name", "version", "fixed_version", "severity", "advisories")


def _newer_fix(row: dict[str, Any], best: dict[str, Any]) -> str:
    """The first sentence of the fix when a newer tag was read and has fewer holes: plain counts."""
    n = best["advisories"]
    has = f"{n} known hole{'s' if n != 1 else ''}" if n else "no known holes"
    line = "image:" if row.get("service") else "FROM"
    return (
        f"Change {line} to {best['image']}: it has {has} with a fix, "
        f"{best['fewer']} fewer than {row['image']}. "
    )


def holes_finding(row: dict[str, Any], repo: str, sha: str) -> FindingIn:
    file, n, holes = row["file"], row["packages"], row["advisories"]
    libraries = row.get("libraries") or 0
    code = resolve(IMAGE + "holes", "code")
    newer = row.get("newer") or []
    steps = " ".join(code.preset.steps) if code.preset else ""
    counts = ", ".join(f"{v} {k}" for k, v in row["counts"].items() if v)
    exploited = (
        f" {row['exploited']} of them {'is' if row['exploited'] == 1 else 'are'} being exploited "
        "in the wild."
        if row["exploited"]
        else ""
    )
    blob = f"https://github.com/{repo}/blob/{sha}/{quote(file)}"
    return FindingIn(
        check_id=IMAGE + "holes",
        category=Category.code,
        severity=_image_severity(row),
        title=f"{row['image']}: {n} package{'s' if n != 1 else ''} with known holes ({file})",
        # The image's name lives in the evidence: moving to a newer tag keeps the issue's identity.
        # A compose file's image is one issue per service.
        location=f"{repo}/{file}#"
        + (f"image-{row['service']}" if row.get("service") else "base-image"),
        summary=(
            f"The {row['stage']} in {file} runs {row['image']}"
            if row.get("service")
            else f"The {row['stage']} of {file} is built on {row['image']}"
        )
        + (f" ({row['os']})" if row["os"] else "")
        + f". It ships {holes} hole{'s' if holes != 1 else ''} that already "
        f"{'has' if holes == 1 else 'have'} a fix ({counts}), in {n} "
        f"package{'s' if n != 1 else ''}"
        + (f", {libraries} of them libraries baked into the image" if libraries else "")
        + f".{exploited}",
        evidence={
            "file": file,
            "line": row["line"] or None,
            "image": row["image"],
            "os": row["os"],
            "packages": n,
            **({"libraries": libraries} if libraries else {}),
            "advisories": holes,
            "counts": row["counts"],
            "known_exploited": row["exploited"],
            # A library also says what kind it is and where in the image it sits.
            "worst": [
                {k: p[k] for k in (*_WORST_KEYS, "kind", "path") if k in p} for p in row["top"][:10]
            ],
            "commit": sha[:12],
            "link": f"{blob}#L{row['line']}" if row["line"] else blob,
            # Newer tags that were read too and have fewer holes, the fewest first.
            **(
                {"newer": [{k: t[k] for k in ("image", "advisories", "fewer")} for t in newer]}
                if newer
                else {}
            ),
        },
        fix=(_newer_fix(row, newer[0]) if newer else "") + steps,
    )


def issues(row: dict[str, Any], repo: str, sha: str) -> list[FindingIn]:
    """A read image's issues: its holes, and from a deep read its keys and risky settings."""
    found = [holes_finding(row, repo, sha)] if row["packages"] else []
    if row.get("keys"):
        found.append(image_deep.keys_finding(row, repo, sha))
    if (row.get("settings") or {}).get("faults"):
        found.append(image_deep.setup_finding(row, repo, sha))
    return found
