"""Writes core/codes/control_data.json: the NIST SP 800-53 Rev. 5 control ids and titles and the
MITRE CWE ids and names that SF codes are labelled with (only ids and short names, plus each CWE's
mapping usage and each control's family). Run by a maintainer when NIST or MITRE publish a new
release, never by the server; the file is committed with the app.
Sources: NIST's OSCAL catalogue (usnistgov/oscal-content, public domain plus CC0) and MITRE's CWE
list XML (cwe.mitre.org, free to use with MITRE's copyright notice, in NOTICE.md).
Uses: httpx (download only). Used by: maintainers; core.codes.controls reads the file it writes.
"""

import argparse
import io
import json
import sys
import xml.etree.ElementTree as ET  # noqa: S405 (MITRE's own file, read by a maintainer)
import zipfile
from pathlib import Path
from typing import Any

NIST_URL = (
    "https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/"
    "NIST_SP-800-53_rev5_catalog.json"
)
CWE_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
OUT = Path(__file__).resolve().parent.parent / "core" / "codes" / "control_data.json"
CWE_NS = "{http://cwe.mitre.org/cwe-8}"


def _fetch(url: str) -> bytes:
    import httpx

    r = httpx.get(url, headers={"User-Agent": "SecFlash (self-hosted)"}, timeout=120)
    r.raise_for_status()
    return r.content


def _label(c: dict[str, Any]) -> str:
    """ "AC-2(1)", the way NIST writes it (the prop without a class)."""
    for p in c.get("props", []):
        if p.get("name") == "label" and "class" not in p:
            return str(p["value"])
    return str(c["id"]).upper()


def _withdrawn(c: dict[str, Any]) -> bool:
    return any(
        p.get("name") == "status" and p.get("value") == "withdrawn" for p in c.get("props", [])
    )


def nist(raw: bytes) -> dict[str, Any]:
    cat = json.loads(raw)["catalog"]
    controls: dict[str, str] = {}
    families: dict[str, str] = {}

    def walk(items: list[dict[str, Any]]) -> None:
        for c in items:
            if not _withdrawn(c):
                controls[_label(c)] = " ".join(str(c["title"]).split())
            walk(c.get("controls", []))

    for g in cat["groups"]:
        families[str(g["id"]).upper()] = str(g["title"])
        walk(g.get("controls", []))
    return {
        "title": "NIST SP 800-53 Rev. 5",
        "version": str(cat["metadata"].get("version", "")),
        "families": families,
        "controls": dict(sorted(controls.items(), key=lambda kv: _sort_key(kv[0]))),
    }


def _sort_key(label: str) -> tuple[str, int, int]:
    fam, _, rest = label.partition("-")
    base, _, enh = rest.partition("(")
    return fam, int(base), int(enh.rstrip(")") or 0)


def cwe(raw_zip: bytes) -> dict[str, Any]:
    with zipfile.ZipFile(io.BytesIO(raw_zip)) as z:
        name = next(n for n in z.namelist() if n.endswith(".xml"))
        xml = z.read(name)
    root = ET.fromstring(xml)  # noqa: S314 (see the import)
    entries: dict[str, list[str]] = {}
    for kind, tag in (("weakness", "Weakness"), ("category", "Category")):
        for el in root.iter(f"{CWE_NS}{tag}"):
            if el.get("Status") == "Deprecated":
                continue
            usage = el.findtext(f"{CWE_NS}Mapping_Notes/{CWE_NS}Usage") or ""
            entries[str(el.get("ID"))] = [str(el.get("Name")), kind, usage]
    return {
        "title": "MITRE CWE",
        "version": str(root.get("Version", "")),
        # id -> [name, "weakness" or "category", MITRE's mapping usage: Allowed, Allowed-with-
        # Review, Discouraged or Prohibited].
        "entries": dict(sorted(entries.items(), key=lambda kv: int(kv[0]))),
    }


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--nist", help="a local copy of NIST's OSCAL SP 800-53 Rev. 5 catalogue JSON")
    ap.add_argument("--cwe", help="a local copy of MITRE's cwec_latest.xml.zip")
    args = ap.parse_args(argv)
    nist_raw = Path(args.nist).read_bytes() if args.nist else _fetch(NIST_URL)
    cwe_raw = Path(args.cwe).read_bytes() if args.cwe else _fetch(CWE_URL)
    data = {"nist": nist(nist_raw), "cwe": cwe(cwe_raw)}
    OUT.write_text(json.dumps(data, indent=0, ensure_ascii=False) + "\n", "utf-8", newline="\n")
    n, c = len(data["nist"]["controls"]), len(data["cwe"]["entries"])
    sys.stdout.write(f"wrote {OUT}: {n} controls, {c} CWE entries\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
