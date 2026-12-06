"""Running Nuclei with fixed arguments and reading its results, for the four checks that use it:
exposed files (the app's own address), takeover (the subdomains, worker.jobs.takeover), the
manual known-exploited check (worker.jobs.security.kev_check) and the once-per-release run of
new templates (worker.jobs.nuclei_release).

Nuclei refuses a template when any one of its tags is on the -etags list, and that wins over
-tags, so a template tagged both `kev` and `cve` never runs with `cve` excluded. That is why the
manual check has its own pair of tag lists (infra/nuclei/manual-*.txt) that nothing else reads.
Every run has the same guards: no out-of-band callbacks, same-host redirects only, local network
refused (except with the dev-only switch), 10 requests a second, no update checks.
Uses: core.config, core.findings, core.host_facts, core.request_header, subprocess (nuclei),
infra/nuclei/*.txt, worker.jobs.security.gitleaks.mask.
Used by: worker.jobs.security (exposed, kev_check, nuclei_new), worker.jobs (takeover,
nuclei_release).
"""

import json
import os
import shutil
import subprocess  # noqa: S404 (runs the nuclei binary with fixed arguments)
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.config import get_settings
from core.findings import Category, FindingIn, Severity
from core.host_facts import DUPLICATES
from core.request_header import ScopedHeader, redact
from worker.jobs.security.gitleaks import mask

NUCLEI_DIR = Path(__file__).resolve().parents[3] / "infra" / "nuclei"
ALLOWED = "allowed-tags.txt"
EXCLUDED = "excluded-tags.txt"
# Only the manual, attack-style check reads these two (owner's OK under rule 15, 2026-11-07).
MANUAL_ALLOWED = "manual-tags.txt"
MANUAL_EXCLUDED = "manual-excluded-tags.txt"
TAKEOVER_TAG = "takeover"  # in allowed-tags.txt; tests/test_takeover.py holds it there
# It repeats our own DNS check (SF-SEC-309, worker.jobs.dangling_dns).
TAKEOVER_SKIP = ("detect-dangling-cname",)
SKIP_PROTOCOLS = "headless,code,javascript,file,workflow"
# A soft ceiling for the Go runtime: the app shares a 4 GB box with everything else.
MEMORY_LIMIT = "1024MiB"
TIMEOUT = 900

SEV_MAP = {
    "critical": Severity.critical,
    "high": Severity.critical,
    "medium": Severity.medium,
    "low": Severity.info,
    "info": Severity.info,
    "unknown": Severity.info,
}


def read_tags(name: str) -> str:
    lines = (NUCLEI_DIR / name).read_text(encoding="utf-8").splitlines()
    return ",".join(t.strip() for t in lines if t.strip() and not t.startswith("#"))


def _base(
    templates: str, out_file: str, tags: str, excluded: str, skip_ids: list[str]
) -> list[str]:
    cmd = [
        "-t",
        templates,
        "-tags",
        tags,
        "-etags",
        excluded,
        "-eid",
        ",".join(sorted(skip_ids)),
        "-ept",
        SKIP_PROTOCOLS,
        "-ni",
        "-fhr",
        "-rl",
        "10",
        "-c",
        "5",
        "-timeout",
        "10",
        "-duc",
        "-jsonl",
        "-silent",
        "-nc",
        "-or",
        "-ot",
        "-o",
        out_file,
    ]
    if not get_settings().secflash_dev_allow_local:
        cmd.append("-lna")
    return cmd


def _own_templates() -> list[str]:
    """Templates that repeat one of our own checks (core.host_facts.DUPLICATES)."""
    return [d.removeprefix("nuclei.") for d in DUPLICATES]


def _with_header(cmd: list[str], target: str, header: ScopedHeader | None) -> list[str]:
    if header is not None and header.applies(target):
        # The app's custom header (core.request_header). -fhr keeps Nuclei on this host, so it
        # never goes to another one. The command line is never logged.
        cmd += ["-H", f"{header.name}: {header.value}"]
    return cmd


def nuclei_command(
    target: str, templates: str, out_file: str, header: ScopedHeader | None = None
) -> list[str]:
    """The exposed-files run: allowed-tags.txt minus excluded-tags.txt, on the app's address."""
    args = _base(templates, out_file, read_tags(ALLOWED), read_tags(EXCLUDED), _own_templates())
    return _with_header(["nuclei", "-u", target, *args], target, header)


def new_command(
    target: str, template_files: list[str], out_file: str, header: ScopedHeader | None = None
) -> list[str]:
    """The exposed-files run (same tags, exclusions and guards) over just these template files."""
    tags, excluded = read_tags(ALLOWED), read_tags(EXCLUDED)
    args = _base(",".join(template_files), out_file, tags, excluded, _own_templates())
    return _with_header(["nuclei", "-u", target, *args], target, header)


def takeover_command(list_file: str, templates: str, out_file: str) -> list[str]:
    """Takeover templates only, on a list of subdomains that passed the guard. No custom header:
    it belongs to the app's own address, not to its other subdomains."""
    skip = [*_own_templates(), *TAKEOVER_SKIP]
    args = _base(templates, out_file, TAKEOVER_TAG, read_tags(EXCLUDED), skip)
    return ["nuclei", "-l", list_file, *args]


def kev_command(
    target: str, templates: str, out_file: str, header: ScopedHeader | None = None
) -> list[str]:
    """The manual known-exploited run. HTTP templates only: other protocols would connect to
    ports the guard (rule 14) never approved."""
    tags, excluded = read_tags(MANUAL_ALLOWED), read_tags(MANUAL_EXCLUDED)
    args = _base(templates, out_file, tags, excluded, _own_templates())
    return _with_header(["nuclei", "-u", target, *args, "-pt", "http"], target, header)


@dataclass
class NucleiRun:
    state: str  # "ran", "timed out", "not installed", or why the templates can't be used
    lines: list[str] = field(default_factory=list)

    @property
    def finished(self) -> bool:
        return self.state == "ran"


def unavailable() -> str:
    """Why Nuclei can't run here; empty when it can."""
    templates = get_settings().nuclei_templates_dir
    if shutil.which("nuclei") is None:
        return "not installed"
    if not Path(templates).is_dir():
        return f"templates missing at {templates}"
    return ""


def execute(
    build: Callable[[str, str, Path], list[str]],
    header: ScopedHeader | None = None,
    *,
    timeout: int = TIMEOUT,
    keep_partial: bool = False,
) -> NucleiRun:
    """Run Nuclei with build(templates, out_file, tmp). With keep_partial, a run over its time
    limit comes back "timed out" with what it had written so far, instead of raising."""
    why = unavailable()
    if why:
        return NucleiRun(why)
    templates = get_settings().nuclei_templates_dir
    env = {**os.environ, "GOMEMLIMIT": MEMORY_LIMIT} if keep_partial else None
    with tempfile.TemporaryDirectory() as tmp:
        out_path = Path(tmp) / "out.jsonl"
        try:
            proc = subprocess.run(  # noqa: S603 (fixed binary and arguments, no shell)
                build(templates, str(out_path), Path(tmp)),
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                env=env,
            )
        except subprocess.TimeoutExpired:
            if not keep_partial:
                raise
            return NucleiRun("timed out", _read(out_path))
        lines = _read(out_path)
    if proc.returncode != 0 and not lines:
        err = redact(proc.stderr[-500:], header.value if header else None)
        raise RuntimeError(f"nuclei exited {proc.returncode}: {err}")
    return NucleiRun("ran", lines)


def _read(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines() if path.exists() else []


def parse_nuclei(lines: list[str]) -> list[FindingIn]:
    out = []
    for line in lines:
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = r.get("info", {})
        out.append(
            FindingIn(
                check_id=f"nuclei.{r.get('template-id', 'unknown')}",
                category=Category.security,
                severity=SEV_MAP.get(str(info.get("severity", "info")).lower(), Severity.info),
                title=str(info.get("name", r.get("template-id", "Nuclei finding")))[:500],
                location=str(r.get("matched-at", r.get("host", "")))[:2000],
                summary=str(info.get("description", "")).strip()[:1500],
                evidence={
                    "template": r.get("template-id"),
                    "matcher": r.get("matcher-name"),
                    # Extracted values can be the leaked secret itself: keep only a masked hint.
                    "extracted": [mask(str(x)) for x in (r.get("extracted-results") or [])[:5]],
                    "tags": info.get("tags"),
                    "nuclei_severity": str(info.get("severity", "info")).lower(),
                    "cve": (info.get("classification") or {}).get("cve-id"),
                },
                fix=str(info.get("remediation", "")).strip()[:1500],
            )
        )
    return out


# Tags of templates that only state a fact about the site (a record exists, a TLS version, who
# issued the certificate, which technology answered). An info result from one is data about the
# check, not something to fix, so it never becomes a finding.
FACT_TAGS = frozenset({"tech", "ssl", "dns", "detect", "tls", "fingerprint"})
MAX_FACTS = 100


def _tags(f: FindingIn) -> set[str]:
    raw = (f.evidence or {}).get("tags")
    if isinstance(raw, str):
        raw = raw.split(",")
    return {str(t).strip().lower() for t in raw or []}


def split_facts(findings: list[FindingIn]) -> tuple[list[FindingIn], list[dict[str, Any]]]:
    """(findings to report, facts to keep in the check's data). Only info results from a
    fact-stating template move; anything with a higher severity, or from another kind of
    template, stays a finding."""
    keep, facts = [], []
    for f in findings:
        said_info = (f.evidence or {}).get("nuclei_severity") == "info"
        if said_info and _tags(f) & FACT_TAGS:
            ev = f.evidence or {}
            facts.append(
                {
                    "template": ev.get("template"),
                    "name": f.title,
                    "location": f.location,
                    "values": ev.get("extracted") or [],
                }
            )
        else:
            keep.append(f)
    return keep, facts[:MAX_FACTS]


def run_nuclei(
    target: str, header: ScopedHeader | None = None
) -> tuple[list[FindingIn], dict[str, Any]]:
    """The exposed-files run."""
    run = execute(lambda tpl, out, _: nuclei_command(target, tpl, out, header), header)
    if not run.finished:
        return [], {"nuclei": run.state}
    findings, facts = split_facts(parse_nuclei(run.lines))
    return findings, {"nuclei": "ran", "results": len(run.lines), "facts": facts}
