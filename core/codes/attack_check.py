"""Checks the technique table (core.codes.attack) against MITRE's ATT&CK Enterprise data file: every
ID exists, isn't revoked or deprecated, has the name MITRE gives it, and the file is the release
the table says. The file is about 55 MB and is never committed; download it when a release comes
out or an ID is added, then run this. Exit code 1 lists what's wrong.

  curl -L -o enterprise-attack.json \
    https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
  uv run python -m core.codes.attack_check enterprise-attack.json

Uses: core.codes.attack. Used by: the command above, tests/test_attack_labels.py.
"""

import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.codes.attack import ATTACK_VERSION, TECHNIQUES


@dataclass(frozen=True)
class Listed:
    """One technique as MITRE's file has it."""

    name: str
    retired: str = ""  # "revoked" or "deprecated"
    moved_to: str = ""  # the ID that replaced a revoked one, when the file says


def _attack_id(obj: dict[str, Any]) -> str:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return str(ref.get("external_id", ""))
    return ""


def read_bundle(bundle: dict[str, Any]) -> tuple[str, dict[str, Listed]]:
    """The release and every technique of a STIX bundle. A live technique wins over a revoked
    one that still carries the same ID."""
    objects = bundle.get("objects", [])
    version = next(
        (
            str(o.get("x_mitre_version", ""))
            for o in objects
            if o.get("type") == "x-mitre-collection"
        ),
        "",
    )
    ids = {o["id"]: _attack_id(o) for o in objects if o.get("type") == "attack-pattern"}
    moved = {
        r["source_ref"]: ids.get(r["target_ref"], "")
        for r in objects
        if r.get("type") == "relationship" and r.get("relationship_type") == "revoked-by"
    }
    listed: dict[str, Listed] = {}
    for o in objects:
        if o.get("type") != "attack-pattern" or not ids[o["id"]]:
            continue
        retired = "revoked" if o.get("revoked") else ""
        retired = retired or ("deprecated" if o.get("x_mitre_deprecated") else "")
        tid = ids[o["id"]]
        if tid in listed and retired:
            continue
        listed[tid] = Listed(str(o.get("name", "")), retired, moved.get(o["id"], ""))
    return version, listed


def problems(table: dict[str, str], version: str, bundle: dict[str, Any]) -> list[str]:
    """What is wrong with the table, in plain lines. Empty when it matches the file."""
    file_version, listed = read_bundle(bundle)
    out: list[str] = []
    if file_version != version:
        out.append(f"the table was checked against {version}, this file is {file_version or '?'}")
    for tid, name in sorted(table.items()):
        found = listed.get(tid)
        if found is None:
            out.append(f"{tid} ({name}) is not in the file")
        elif found.retired:
            now = f", now {found.moved_to}" if found.moved_to else ""
            out.append(f"{tid} ({name}) is {found.retired}{now}")
        elif found.name != name:
            out.append(f"{tid} is called {found.name!r}, the table says {name!r}")
    return out


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        sys.stderr.write((__doc__ or "") + "\n")
        return 2
    bundle = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    wrong = problems(TECHNIQUES, ATTACK_VERSION, bundle)
    for line in wrong:
        sys.stdout.write(line + "\n")
    if not wrong:
        sys.stdout.write(f"{len(TECHNIQUES)} techniques match ATT&CK {ATTACK_VERSION}\n")
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
