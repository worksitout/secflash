"""The code catalogue as plain data for the dashboard: every SF code with its group and subgroup,
its title, one sentence on what it means, how to fix it (our preset steps, or the preset of the
code it repeats, with its snippet, examples per stack, false-alarm note and references) and its
OWASP Top 10 category and CWEs, plus the OWASP category table, its MITRE ATT&CK techniques with
the table of the ones in use, and its NIST SP 800-53 controls with the names of the controls and
CWEs in use. Written to
web/src/lib/issueCodes.json, which feeds the "Issue codes" docs page and the tooltips on code and
OWASP, ATT&CK, CWE and NIST chips; tests/test_codes_export.py fails when the file is out of date.

Regenerate: uv run python -m core.codes.export
Uses: core.codes, core.codes.attack, core.codes.controls, core.codes.owasp.
Used by: tests/test_codes_export.py, the command above.
"""

import json
import re
import sys
from pathlib import Path
from typing import Any

from core.codes import ALL_GROUPS, CODES, OTHER, Code, by_code, group_for
from core.codes.attack import ATTACK_TITLE, ATTACK_VERSION, technique
from core.codes.controls import (
    control,
    control_sort_key,
    cwe_title,
    cwe_version,
    nist_title,
    nist_version,
    weakness,
)
from core.codes.model import Snippet
from core.codes.owasp import NO_OWASP, OWASP_EDITION, OWASP_TITLE, OWASP_TOP10

OUT = Path(__file__).resolve().parents[2] / "web" / "src" / "lib" / "issueCodes.json"
NUCLEI_CODE = "SF-SEC-307"  # the Nuclei catch-all (core.host_facts explains its facts)


def _first_sentence(text: str) -> str:
    m = re.match(r"(.+?[.!?])(\s|$)", text.strip())
    return m.group(1) if m else text.strip()


def _meaning(c: Code, sub_name: str) -> str:
    if c.preset:
        return _first_sentence(c.preset.why)
    target = by_code(c.same_as) if c.same_as else None
    if target:
        return (
            f"ZAP found the same thing as {target.code} ({target.name}); the report shows them "
            "as one row."
        )
    if c.code == NUCLEI_CODE:
        return (
            "A Nuclei template matched something that has no code of its own; the report keeps "
            "one row per template. Info-level detect results (DNS records, TLS details) are "
            "facts about the host, shown apart and not scored."
        )
    if c in OTHER.values() or c.number % 100 == 99:
        kind = (group_for(c).name if c in OTHER.values() else sub_name).lower()
        article = "An" if kind[0] in "aeiou" else "A"
        return (
            f"{article} {kind} finding that no other code covers yet; each check keeps its own "
            "row, with the check's own text."
        )
    if c.catch_all:
        return (
            f"{c.name}: a result that has no code of its own yet; the report keeps one row per "
            "check."
        )
    return (
        f"{c.name}. There's no written guide for this code yet; the finding's evidence and the "
        "check's own fix text are the guide."
    )


def _snippet(s: Snippet) -> dict[str, str]:
    return {"lang": s.lang, "code": s.code}


def catalogue() -> list[dict[str, Any]]:
    out = []
    for c in sorted(CODES, key=lambda c: (c.group_code, c.number)):
        g = group_for(c)
        sub = g.subgroup(c.subgroup)
        target = by_code(c.same_as) if c.same_as else None
        preset = c.preset or (target.preset if target else None)
        out.append(
            {
                "code": c.code,
                "name": c.name,
                "group": g.key,
                "group_name": g.name,
                "subgroup": sub.number,
                "subgroup_name": sub.name,
                "meaning": _meaning(c, sub.name),
                "why": preset.why if preset else "",
                "steps": list(preset.steps) if preset else [],
                "snippet": _snippet(preset.snippet) if preset and preset.snippet else None,
                "examples": [_snippet(e) for e in preset.examples] if preset else [],
                "false_alarm": preset.false_alarm if preset else "",
                "refs": [{"label": lb, "url": u} for lb, u in preset.refs] if preset else [],
                "same_as": c.same_as,
                "owasp": list(c.owasp),
                "cwe": list(c.cwe),
                "attack": list(c.attack),
                "nist": list(c.nist),
                # Why a Security or Exposure code has no OWASP category (empty otherwise).
                "owasp_none": NO_OWASP.get(c.code, ""),
            }
        )
    return out


def owasp() -> dict[str, Any]:
    return {
        "edition": OWASP_EDITION,
        "title": OWASP_TITLE,
        "categories": [
            {"id": c.id, "name": c.name, "url": c.url, "about": c.about} for c in OWASP_TOP10
        ],
    }


def attack() -> dict[str, Any]:
    """The techniques at least one code is labelled with, by ID."""
    used = sorted({tid for c in CODES for tid in c.attack})
    found = [t for t in map(technique, used) if t is not None]
    return {
        "version": ATTACK_VERSION,
        "title": ATTACK_TITLE,
        "techniques": [{"id": t.id, "name": t.name, "url": t.url} for t in found],
    }


def nist() -> dict[str, Any]:
    """The NIST SP 800-53 controls at least one code is labelled with, in NIST's order."""
    used = sorted({cid for c in CODES for cid in c.nist}, key=control_sort_key)
    found = [x for x in map(control, used) if x is not None]
    return {
        "title": nist_title(),
        "version": nist_version(),
        "controls": [{"id": x.id, "name": x.name, "family": x.family} for x in found],
    }


def cwe() -> dict[str, Any]:
    """The CWEs at least one code is labelled with, by number."""
    used = sorted({n for c in CODES for n in c.cwe})
    found = [w for w in map(weakness, used) if w is not None]
    return {
        "title": cwe_title(),
        "version": cwe_version(),
        "weaknesses": [{"id": w.id, "name": w.name, "url": w.url} for w in found],
    }


def groups() -> list[dict[str, Any]]:
    return [
        {
            "key": g.key,
            "code": g.code,
            "name": g.name,
            "subgroups": [{"number": s.number, "name": s.name} for s in g.subgroups],
        }
        for g in ALL_GROUPS
    ]


def render() -> str:
    data = {
        "groups": groups(),
        "owasp": owasp(),
        "attack": attack(),
        "nist": nist(),
        "cwe": cwe(),
        "codes": catalogue(),
    }
    return json.dumps(data, indent=1, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    OUT.write_text(render(), encoding="utf-8", newline="\n")
    sys.stdout.write(f"wrote {OUT}\n")
