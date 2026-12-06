"""Writes the popular-names lists that safe installs compare package names with (look-alikes):
the most-downloaded npm and PyPI names, one per line, most-downloaded first, in
worker/jobs/installs/popular_npm.txt and popular_pypi.txt. Run by a maintainer (weekly is plenty),
never by the server; the lists are committed with the app.
npm: the candidate names come from npm-high-impact (MIT, Titus Wormer: npm's own "high impact"
packages), read as text and never run; each name's weekly downloads come from npm's own downloads
API (api.npmjs.org), and the list is sorted by them. PyPI: downloads over the last 30 days from
PyPI's public download dataset (CC BY 4.0, PyPI), read through ClickHouse's public ClickPy copy.
Uses: httpx. Used by: maintainers; worker.jobs.installs.names reads the files it writes.
"""

import argparse
import re
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote

import httpx

HEADERS = {"User-Agent": "SecFlash (self-hosted)"}
OUT = Path(__file__).resolve().parent.parent / "worker" / "jobs" / "installs"
NPM_SOURCE_TAG = "1.13.0"
NPM_CANDIDATES = (
    f"https://raw.githubusercontent.com/wooorm/npm-high-impact/{NPM_SOURCE_TAG}/lib/top-download.js"
)
NPM_DOWNLOADS = "https://api.npmjs.org/downloads/point/last-week/{names}"
NPM_BULK = 128  # the downloads API's limit for unscoped names in one request
CLICKPY = "https://sql-clickhouse.clickhouse.com/?user=demo"
# The public copy reads at most a billion rows a query and quietly stops there, so the 30-day
# sums are asked only for the names that lead on all-time downloads (a small table), through the
# per-day table's own index (project, date).
PYPI_ALL_TIME = (
    "SELECT project, sum(count) AS c FROM pypi.pypi_downloads GROUP BY project "
    "ORDER BY c DESC LIMIT {top} FORMAT TSV"
)
PYPI_RECENT = (
    "SELECT project, sum(count) AS c FROM pypi.pypi_downloads_per_day "
    "WHERE project IN ({names}) AND date >= today() - 30 GROUP BY project FORMAT TSV"
)
NAME = re.compile(r"'((?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*)'", re.IGNORECASE)


def npm_candidates(client: httpx.Client, count: int) -> list[str]:
    r = client.get(NPM_CANDIDATES)
    r.raise_for_status()
    names = list(dict.fromkeys(NAME.findall(r.text)))
    return names[:count]


def npm_weekly(
    client: httpx.Client, names: list[str], pause: float, scoped: bool
) -> dict[str, int]:
    """Weekly downloads per name from npm's own API; a name it doesn't answer for is left out.
    The API counts unscoped names 128 to a request; a scoped name needs a request of its own, so
    those are asked only with scoped=True (npm slows such runs down quickly)."""
    out: dict[str, int] = {}
    plain = [n for n in names if not n.startswith("@")]
    for i in range(0, len(plain), NPM_BULK):
        batch = plain[i : i + NPM_BULK]
        for wait in (0, 10, 30):
            time.sleep(wait)
            r = client.get(NPM_DOWNLOADS.format(names=",".join(batch)))
            if r.status_code != 429:
                break
        if r.status_code == 200:
            for name, row in (r.json() or {}).items():
                if isinstance(row, dict) and isinstance(row.get("downloads"), int):
                    out[name] = row["downloads"]
        time.sleep(pause)
    for n, name in enumerate(x for x in names if scoped and x.startswith("@")):
        r = client.get(NPM_DOWNLOADS.format(names=quote(name, safe="@")))
        if r.status_code == 429:
            print(f"npm asked to slow down after {n} scoped names; the rest are estimated")
            break
        if r.status_code == 200 and isinstance(r.json().get("downloads"), int):
            out[name] = r.json()["downloads"]
        time.sleep(pause)
    return out


def estimated(candidates: list[str], counts: dict[str, int]) -> dict[str, int]:
    """Every candidate's weekly downloads: npm's count, or for a name without one, the count of
    the nearest counted name before it in the candidate order (that order is by downloads too)."""
    out: dict[str, int] = {}
    last = max(counts.values(), default=0)
    for name in candidates:
        last = counts.get(name, last)
        out[name] = last
    return out


def build_npm(
    client: httpx.Client, top: int, pause: float, scoped: bool = False
) -> tuple[list[str], str]:
    candidates = npm_candidates(client, int(top * 1.3))
    counts = npm_weekly(client, candidates, pause, scoped)
    rank = {n: i for i, n in enumerate(candidates)}
    guess = estimated(candidates, counts)
    ordered = sorted(candidates, key=lambda n: (-guess[n], rank[n]))
    source = (
        f"names from npm-high-impact {NPM_SOURCE_TAG} (MIT, Titus Wormer), ordered by npm's own "
        f"weekly downloads (api.npmjs.org); {len(counts)} of {len(candidates)} counted, the rest "
        "placed by the candidate order"
    )
    return ordered[:top], source


def _clickpy(client: httpx.Client, query: str) -> list[list[str]]:
    r = client.post(CLICKPY, content=query)
    r.raise_for_status()
    return [line.split("	") for line in r.text.splitlines() if line.strip()]


def build_pypi(client: httpx.Client, top: int) -> tuple[list[str], str]:
    leaders = list(
        dict.fromkeys(row[0] for row in _clickpy(client, PYPI_ALL_TIME.format(top=int(top * 1.6))))
    )
    counts: dict[str, int] = {}
    for i in range(0, len(leaders), 1000):
        quoted = ",".join(
            "'" + n.replace("\\", "").replace("'", "") + "'" for n in leaders[i : i + 1000]
        )
        for name, count in _clickpy(client, PYPI_RECENT.format(names=quoted)):
            counts[name] = int(count)
    names = sorted(leaders, key=lambda n: -counts.get(n, 0))
    source = (
        "PyPI downloads over 30 days from PyPI's public download dataset (CC BY 4.0, PyPI), "
        f"read through ClickHouse's ClickPy copy; {len(counts)} of {len(leaders)} counted"
    )
    return names[:top], source


def write(path: Path, names: list[str], source: str) -> None:
    day = datetime.now(UTC).date().isoformat()
    head = [
        "# Popular package names for SecFlash's look-alike check, most-downloaded first.",
        f"# Source: {source}.",
        f"# Written {day} by scripts/popular_packages.py. One name per line.",
    ]
    path.write_text("\n".join(head + names) + "\n", encoding="utf-8")
    print(f"{path}: {len(names)} names")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--registry", choices=["npm", "pypi", "both"], default="both")
    p.add_argument("--top", type=int, default=5000)
    p.add_argument("--pause", type=float, default=0.2, help="Seconds between npm requests.")
    p.add_argument("--out-dir", type=Path, default=OUT)
    p.add_argument(
        "--count-scoped", action="store_true", help="Ask npm for each scoped name's count too."
    )
    args = p.parse_args()
    with httpx.Client(timeout=60, headers=HEADERS, follow_redirects=True) as client:
        if args.registry in ("npm", "both"):
            names, source = build_npm(client, args.top, args.pause, args.count_scoped)
            write(args.out_dir / "popular_npm.txt", names, source)
        if args.registry in ("pypi", "both"):
            names, source = build_pypi(client, args.top)
            write(args.out_dir / "popular_pypi.txt", names, source)
    return 0


if __name__ == "__main__":
    sys.exit(main())
