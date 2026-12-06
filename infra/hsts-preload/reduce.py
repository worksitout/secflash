"""Turns Chromium's HSTS preload list (net/http/transport_security_state_static.json, BSD-3-Clause)
into the small file the headers check reads: one line per HTTPS-only name, "name<TAB>1" when its
subdomains are covered too, else "name<TAB>0", sorted. Everything else in the JSON is dropped.
Uses: the standard library only. Used by: infra/docker/worker.Dockerfile at build time
(python3 -I reduce.py <in.json> <out.txt>), tests/test_hsts_preload.py.
"""

import json
import sys


def reduce(text: str) -> list[str]:
    """The kept lines from the JSON's text. Its comments are whole lines starting with //."""
    body = "".join(line for line in text.splitlines(True) if not line.lstrip().startswith("//"))
    rows = set()
    for entry in json.loads(body)["entries"]:
        name = str(entry.get("name", "")).strip().lower().rstrip(".")
        if entry.get("mode") != "force-https" or not name or any(c in name for c in "\t\n "):
            continue
        rows.add(f"{name}\t{1 if entry.get('include_subdomains') else 0}")
    return sorted(rows)


def main(source: str, target: str) -> None:
    with open(source, encoding="utf-8") as f:
        rows = reduce(f.read())
    with open(target, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(rows) + "\n")
    print(f"{len(rows)} names")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
