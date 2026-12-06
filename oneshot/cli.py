"""The one-shot scan's command line: `python -m oneshot https://example.com`. Prints the report
(text, JSON or Markdown) or writes it to a file, and exits 0 when nothing is at or above
--fail-on, 1 when something is, 2 on an error (a refused address, the site's pages couldn't be
checked, the file couldn't be written). Reads no token, stores nothing, sends nothing anywhere
but to the site, DNS and the domain registry lookup the checks already use.

Uses: argparse, core.config, core.targets, oneshot.checks, oneshot.report.
Used by: oneshot.__main__ (entry, the image's entrypoint).
"""

import argparse
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import TextIO

from core.config import get_settings
from core.targets import TargetBlocked
from oneshot.checks import make_target, scan, site_answered
from oneshot.report import OWN_SITES, as_data, as_json, as_text

OK, FOUND, ERROR = 0, 1, 2
# --fail-on value -> the severities that fail the run.
FAIL_ON = {
    "critical": ("critical",),
    "medium": ("critical", "medium"),
    "info": ("critical", "medium", "info"),
    "none": (),
}


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="secflash-oneshot",
        description="Look-only checks of one site: headers, certificate, email and DNS records, "
        "exposed files, admin panels, CORS. " + OWN_SITES,
    )
    p.add_argument("site", help="The site's address, e.g. https://example.com")
    p.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    p.add_argument("--output", metavar="FILE", help="Write the report to this file")
    p.add_argument(
        "--fail-on",
        choices=list(FAIL_ON),
        default="critical",
        help="Exit 1 when an issue is this severe or worse (default: critical)",
    )
    return p


def main(
    argv: Sequence[str] | None = None, out: TextIO = sys.stdout, err: TextIO = sys.stderr
) -> int:
    args = _parser().parse_args(argv)
    try:
        target = make_target(args.site)
    except TargetBlocked as exc:
        print(f"Can't scan {args.site}: {exc}.", file=err)
        return ERROR
    runs = scan(target, lambda label: print(f"Checking: {label}", file=err))
    data = as_data(target, runs, datetime.now(UTC))
    text = as_text(data)
    report = {"text": text, "json": as_json(data), "markdown": as_text(data, md=True)}[args.format]
    if args.output:
        try:
            Path(args.output).write_text(report, encoding="utf-8")
        except OSError as exc:
            print(f"Couldn't write {args.output}: {exc}", file=err)
            return ERROR
        report = text + f"\nReport written to {args.output}\n"
    out.write(report)
    if any(data["counts"][s] for s in FAIL_ON[args.fail_on]):
        return FOUND
    if not site_answered(runs):
        print("The site's pages couldn't be checked, so this is not a clean result.", file=err)
        return ERROR
    return OK


def entry(argv: Sequence[str] | None = None, err: TextIO = sys.stderr) -> int:
    """What `python -m oneshot` runs: main(), unless the SSRF guard's dev-only local switch is
    set. That switch is for SecFlash's own tests, so here local and private addresses stay
    refused whatever the environment or a .env file says."""
    try:
        dev_local = get_settings().secflash_dev_allow_local
    except ValueError:  # the settings themselves refuse it on a production image
        dev_local = True
    if dev_local:
        print("SECFLASH_DEV_ALLOW_LOCAL is set. Remove it: this scan never allows it.", file=err)
        return ERROR
    return main(argv, err=err)
