"""How serious an OSV record is, from wherever its source keeps that: GitHub's rating, an Ubuntu
priority, a CVSS 3 vector (the 3.1 formula), a package's own severity or Debian urgency. CVSS 4
needs a lookup table we don't carry, so a v4-only record says "unknown" rather than a guess.
Uses: nothing. Used by: worker.jobs.threats.osv.
"""

import math
import re
from collections.abc import Iterator
from typing import Any

WORDS = {
    "critical": "critical",
    "high": "high",
    "important": "high",
    "moderate": "medium",
    "medium": "medium",
    "low": "low",
    "negligible": "low",
    "unimportant": "low",
}
AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
UI = {"N": 0.85, "R": 0.62}
IMPACT = {"H": 0.56, "L": 0.22, "N": 0.0}
_METRIC = re.compile(r"([A-Z]+):([A-Z])")


def _round_up(value: float) -> float:
    return math.ceil(round(value * 100000) / 10000) / 10


def cvss3(vector: str) -> float | None:
    """The base score of a CVSS 3.x vector, or None when it can't be read."""
    if not vector.startswith("CVSS:3"):
        return None
    m = dict(_METRIC.findall(vector))
    try:
        changed = m["S"] == "C"
        pr = (PR_CHANGED if changed else PR_UNCHANGED)[m["PR"]]
        exploitability = 8.22 * AV[m["AV"]] * AC[m["AC"]] * pr * UI[m["UI"]]
        c, i, a = IMPACT[m["C"]], IMPACT[m["I"]], IMPACT[m["A"]]
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    return _round_up(min((1.08 if changed else 1) * (impact + exploitability), 10))


def _rating(score: float) -> str:
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    return "low" if score > 0 else "unknown"


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _words(doc: dict[str, Any]) -> Iterator[str]:
    yield str(_dict(doc.get("database_specific")).get("severity") or "")
    for entry in doc.get("severity") or []:
        if str(_dict(entry).get("type")) == "Ubuntu":
            yield str(_dict(entry).get("score") or "")
    for affected in doc.get("affected") or []:
        for part in ("ecosystem_specific", "database_specific"):
            specific = _dict(_dict(affected).get(part))
            yield str(specific.get("severity") or specific.get("urgency") or "")


def of_record(doc: dict[str, Any]) -> str:
    """critical, high, medium, low or unknown."""
    for word in _words(doc):
        found = WORDS.get(word.strip().lower().rstrip("*"))
        if found:
            return found
    scores = [cvss3(str(_dict(entry).get("score") or "")) for entry in doc.get("severity") or []]
    known = [s for s in scores if s is not None]
    return _rating(max(known)) if known else "unknown"
