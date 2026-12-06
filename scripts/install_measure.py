"""Measures the safe-install verdicts against the real registries (not run in tests): over the
popular-names lists (target: none blocked), or over a file of names, one per line (known malicious
names: all blocked; made-up names: all blocked; look-alikes: all blocked or asked). Prints how many
were allowed, asked and blocked, and every name that was asked or blocked with its reason codes.
Asks npm or PyPI (and, with --osv, OSV.dev) one package at a time, --pause seconds apart, with
SecFlash's plain User-Agent and nothing else.
Uses: httpx, worker.jobs.installs (facts, names, verdict), worker.jobs.package_check.
Used by: maintainers, when the rules or thresholds change.
"""

import argparse
import sys
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import httpx

sys.path[:0] = [
    str(Path(__file__).resolve().parent.parent),
    str(Path(__file__).resolve().parent.parent / "api"),
]

from worker.jobs import package_check  # noqa: E402
from worker.jobs.installs import facts, names, verdict  # noqa: E402

ECOSYSTEMS = {"npm": "npm", "pypi": "PyPI"}


def sample(listed: list[str], count: int, start: int) -> list[str]:
    """count names spread evenly over the list from start, so every rank band is in it."""
    pool = listed[start:]
    if count >= len(pool):
        return pool
    step = len(pool) / count
    return [pool[int(i * step)] for i in range(count)]


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--registry", choices=list(ECOSYSTEMS), required=True)
    p.add_argument("--names-file", type=Path, help="Names to check, one per line.")
    p.add_argument("--count", type=int, default=200, help="Popular names to sample.")
    p.add_argument("--start", type=int, default=0, help="Skip this many popular names first.")
    p.add_argument("--pause", type=float, default=2.0, help="Seconds between packages.")
    p.add_argument("--osv", action="store_true", help="Also ask OSV.dev (holes, malware).")
    args = p.parse_args()
    eco = ECOSYSTEMS[args.registry]
    if args.names_file:
        wanted = names.read_list(args.names_file.read_text(encoding="utf-8").splitlines())
    else:
        wanted = sample(names.popular(eco).names, args.count, args.start)
    said: Counter[str] = Counter()
    flagged: list[str] = []
    with httpx.Client(timeout=package_check.TIMEOUT, headers=package_check.HEADERS) as client:
        for i, name in enumerate(wanted):
            if i:
                time.sleep(args.pause)
            found = facts.gather(client, eco, name, None)
            answer: dict = {}
            if args.osv:
                try:
                    answer = package_check.answer(
                        eco, name, found.version, package_check.OsvOnline(client), lambda: ""
                    )
                except Exception as exc:  # noqa: BLE001 (a measurement keeps going)
                    answer = {"osv_problem": f"OSV: {type(exc).__name__}"}
            result, reasons = verdict.decide(found, answer, datetime.now(UTC))
            said[result] += 1
            if result != verdict.ALLOW or found.problem:
                why = ", ".join(r.code for r in reasons) or found.problem
                flagged.append(f"{result:<5} {name}: {why}")
            print(f"\r{i + 1}/{len(wanted)}", end="", file=sys.stderr, flush=True)
    print(file=sys.stderr)
    print(
        f"{eco}: {len(wanted)} names, "
        + ", ".join(f"{said[k]} {k}" for k in ("allow", "ask", "block"))
    )
    for line in flagged:
        print("  " + line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
