"""Builds two small data files the worker ships, from files downloaded by hand into empty folders:
the Open Cookie Database CSV (Apache-2.0) into worker/data/cookies/cookies.json (name, platform,
purpose, controller, prefix flag), and cdncheck's sources_data.json (MIT) into
worker/data/cdncheck/ranges.json (merged address ranges per provider and kind).
Uses: the standard library only. Used by: whoever refreshes the data, then commits it.

Run with the downloaded files as arguments, never from inside their folders:
  python -I scripts/build_label_data.py <open-cookie-database.csv> <sources_data.json>
"""

import csv
import ipaddress
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "worker" / "data"
PURPOSES = ("Analytics", "Marketing", "Functional", "Security", "Necessary", "Personalization")
KINDS = ("cdn", "waf", "cloud")


def cookies(csv_path: Path) -> dict[str, object]:
    """Exact names and name prefixes. Only the fields the cookie findings show are kept."""
    exact: dict[str, list[str]] = {}
    prefix: dict[str, list[str]] = {}
    with csv_path.open(encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            name = (row.get("Cookie / Data Key name") or "").strip()
            purpose = (row.get("Category") or "").strip()
            if not name or purpose not in PURPOSES or len(name) > 100:
                continue
            entry = [
                (row.get("Platform") or "").strip()[:80],
                purpose,
                (row.get("Data Controller") or "").strip()[:80],
            ]
            table = prefix if (row.get("Wildcard match") or "").strip() == "1" else exact
            table.setdefault(name, entry)  # the first row for a name wins, as in the CSV order
    return {"exact": dict(sorted(exact.items())), "prefix": dict(sorted(prefix.items()))}


def ranges(json_path: Path) -> dict[str, dict[str, list[str]]]:
    """Per kind and provider, the ranges merged (collapse_addresses), IPv4 and IPv6."""
    doc = json.loads(json_path.read_text(encoding="utf-8"))
    out: dict[str, dict[str, list[str]]] = {}
    for kind in KINDS:
        for provider, cidrs in sorted((doc.get(kind) or {}).items()):
            nets = []
            for c in cidrs:
                try:
                    nets.append(ipaddress.ip_network(str(c), strict=False))
                except ValueError:
                    continue
            merged = [
                *ipaddress.collapse_addresses(n for n in nets if n.version == 4),
                *ipaddress.collapse_addresses(n for n in nets if n.version == 6),
            ]
            if merged:
                out.setdefault(kind, {})[provider] = [str(n) for n in merged]
    return out


def main() -> None:
    csv_path, json_path = Path(sys.argv[1]), Path(sys.argv[2])
    (ROOT / "cookies").mkdir(exist_ok=True)
    (ROOT / "cdncheck").mkdir(exist_ok=True)
    out = ROOT / "cookies" / "cookies.json"
    out.write_text(json.dumps(cookies(csv_path), separators=(",", ":")) + "\n", encoding="utf-8")
    out2 = ROOT / "cdncheck" / "ranges.json"
    out2.write_text(json.dumps(ranges(json_path), separators=(",", ":")) + "\n", encoding="utf-8")
    print(out, out.stat().st_size, out2, out2.stat().st_size)


if __name__ == "__main__":
    main()
