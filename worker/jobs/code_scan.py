"""Code scan: clone the app's GitHub repo into a temporary folder, run separate scanners on it,
store what they found as `code` findings, and delete the folder. The files can also come from a
repo on GitLab or Bitbucket, as the host's archive of one commit (worker.jobs.code_archive), or
from a repo zip a person uploaded (worker.jobs.code_upload): the same scanners then read the
unpacked tree, which has no git history (worker.jobs.code_source says what a source of files is).

- OSV-Scanner: packages in lockfiles with known vulnerabilities (asks osv.dev, sending package
  names and versions only). One finding per vulnerable package, with its EPSS score; one more per
  package with a hole on CISA's KEV list; malware (MAL- ids) as its own finding (code_deps).
  A dev-only package's hole is one step lower, "Dev only"; one retire.js also saw on the live
  site is one step higher, "Also on the live site" (threats.inventory); one in a package the
  repo's own code never imports is medium at most (code_reach). A folder with a package.json
  and no lockfile is read from its ranges (code_deps_ranges).
- Betterleaks, in gitleaks' place (worker.jobs.secret_tool, code_secrets): keys and passwords
  anywhere in the git history, also ones deleted later, one finding per key with the places it
  is in. Rows an older version stored per place are merged into the key's one row first
  (app.services.finding_adopt). With key checks on in Settings (app.services.scan_options, off
  unless an admin turned them on) Betterleaks also asks each key's service whether the key
  still works: the key goes to that service and nowhere else, and one that works is critical.
  Kinds of key whose issue was marked expected or accepted (a planted decoy) are never asked
  about: their rules run in a second pass without asking (secret_tool.split_validation).
- Trivy (config): Dockerfile, compose, Kubernetes and Terraform misconfigurations
  (worker.jobs.code_config).
- Trivy (fs, offline) plus npm lockfiles: copyleft licences and the repo's CycloneDX SBOM, stored
  as the app's newest (code_licenses, app.services.sbom), which also refreshes the app's
  inventory for threat matching. Packages whose lockfile names no licence get the one a registry
  lists (stored by threats.latest), or are counted as not known (licence_gaps).
- Risky code patterns (worker.jobs.code_patterns): Bandit, ESLint with our own rules, gosec,
  Opengrep with our own rules, which follows request data to a dangerous call in one file, and
  our own line rules for what none of those has a rule for (templates, XML entities, MongoDB
  queries, sign-in tokens, the CSRF check, mass assignment, archives, redirects). Request data
  traced into SQL, a shell, code run or a template is critical; the first scan that rates so
  after one that didn't doesn't alert for those rises (code_patterns.rating).
- What the repo uses and what we didn't find in it (worker.jobs.repo_scan): no tool, kept in the
  result for the Cloud page, never a finding.
- The API routes the repo declares (worker.jobs.code_routes): files read as text, methods and
  paths kept in the result for Inventory, never a finding.
- Every route with its parameters, file and line (OWASP Noir, a static read with its AI off) and
  the repo's OpenAPI file (worker.jobs.code_route_map), for Inventory's Routes tab.
- The AI the repo uses (worker.jobs.code_ai): SDKs, models, agent frameworks, agent tools and
  MCP servers, for Inventory's AI tab; a tool that fetches an address from its input is an issue.
- GitHub workflow files (worker.jobs.code_workflows): zizmor, offline, on copies of the files.
- worker.jobs.code_more: AI model files that run code when loaded (picklescan), GitLab CI, Azure
  Pipelines and Tekton files (poutine, on copies of the files) and MCP tool text (Cisco's rules
  with YARA-X). Each reads files only.
- What is read as text with no tool (worker.jobs.code_text): AI agent config files (.mcp.json
  and the like) and the holes AI coding tools leave (Supabase policies from the SQL files, a
  service_role key in browser code, routes with no login check, unsigned payment webhooks, login
  routes with no rate limit) and mobile apps (worker.jobs.code_mobile: security rules and
  store rules, category "store"), and JavaScript libraries copied into the repo in a version
  with known holes (worker.jobs.code_libs, the retire.js data file).
- Where the app runs (worker.jobs.cloud_setup): hosting config files, Dockerfiles, compose files
  and the base image's known holes, for the Cloud page. With deep image scans on in Settings
  (app.services.scan_options) the image's libraries, keys and settings are read too.

Findings in files outside the app's repo scope (include/exclude globs plus the repo's own
.secflashignore) and in development files are dropped before saving; a package hole in a
development file is info and a finding in a helper-script folder is one step lower
(worker.jobs.code_scope). The GitHub clone is worker.jobs.code_github's: the token goes to git
through environment config (never in the command line or a URL). A scanner that isn't installed
or fails leaves its old findings open (it proves nothing). An empty repo or a missing branch ends
the job with a plain reason before cloning, never retried (JobSkipped). Heavy job.
Uses: subprocess (osv-scanner, betterleaks or gitleaks, trivy), app.services (sbom,
finding_adopt, scan_options, check_results),
core.findings, core.repo_scope, worker.jobs (code_archive, code_config, code_deps,
code_deps_calls, code_github, code_ai, code_licenses, code_lockfiles, code_patterns, code_reach,
code_route_map, code_routes, code_scope, code_secrets,
code_source, code_text, code_upload, code_workflows, licence_gaps, repo_scan, save, secret_tool,
code_more, security.exploit_data, security.vulnrichment, threats.inventory, threats.latest).
Used by: worker.jobs (code_scan), and worker.jobs.change_review, which reuses the runners and
the parsers.
"""

import json
import os
import shutil
import subprocess  # noqa: S404 (fixed binaries and arguments, no shell)
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from app.services import finding_adopt, scan_options
from app.services import sbom as sbom_service
from app.services.check_results import latest_result
from app.services.repo_hosts import host_key
from core.config import get_settings
from core.findings import FindingIn
from core.repo_hosts import GITHUB
from core.repo_scope import dev_excludes, parse_repo_patterns, path_in_scope, read_ignore_file
from worker import cancel
from worker.jobs import (
    cloud_setup,
    code_ai,
    code_archive,
    code_deps,
    code_deps_calls,
    code_deps_ranges,
    code_dev_only,
    code_licenses,
    code_lockfiles,
    code_more,
    code_patterns,
    code_reach,
    code_route_map,
    code_routes,
    code_secrets,
    code_text,
    code_upload,
    code_workflows,
    licence_gaps,
    repo_scan,
    secret_tool,
)
from worker.jobs.base import JobContext
from worker.jobs.code_config import trivy_findings
from worker.jobs.code_github import TIMEOUT, github_source
from worker.jobs.code_patterns import rating
from worker.jobs.code_scope import (  # noqa: F401 (also imported from here)
    by_place,
    finding_file,
    in_scope,
    reported,
)
from worker.jobs.code_secrets import (  # noqa: F401 (also imported from here)
    GENERIC_NOTE,
    LEAKED_IN_HISTORY,
    SECRET_TEXT,
    gitleaks_cmd,
    gitleaks_findings,
    gitleaks_step,
)
from worker.jobs.code_source import Source
from worker.jobs.save import save
from worker.jobs.security import exploit_data, vulnrichment
from worker.jobs.security.exploit_data import ExploitData
from worker.jobs.threats import inventory, latest

SOURCE = "code_scan"
# trivy without network: no vulnerability or Java database downloads, no lookups, no usage
# data, no version check.
TRIVY_OFFLINE = [
    "--quiet", "--skip-db-update", "--skip-java-db-update", "--offline-scan",
    "--disable-telemetry", "--skip-version-check",
]  # fmt: skip


def run_tool(cmd: list[str], ok_codes: tuple[int, ...] = (0, 1)) -> str | None:
    """Run a scanner; None when it isn't installed. Exit 1 means "found something". OSV-Scanner
    gets the Go setup for its call check (code_deps_calls) and a module folder of its own, deleted
    when it ends."""
    exe = shutil.which(cmd[0])
    if exe is None:
        return None
    env = {**os.environ, "TRIVY_CACHE_DIR": str(Path(get_settings().data_dir) / "trivy")}
    gopath = None
    if cmd[0] == "osv-scanner":
        gopath = Path(tempfile.mkdtemp(prefix="secflash-gomod-", dir=scratch()))
        env = {**env, **code_deps_calls.go_env(gopath)}
    try:
        proc = subprocess.run(  # noqa: S603
            [exe, *cmd[1:]], capture_output=True, text=True, timeout=TIMEOUT, check=False, env=env
        )
    finally:
        if gopath is not None:
            shutil.rmtree(gopath, ignore_errors=True)
    if proc.returncode not in ok_codes:
        raise RuntimeError(f"{cmd[0]} exited {proc.returncode}: {proc.stderr.strip()[-300:]}")
    return proc.stdout


# --- the job ---------------------------------------------------------------------------------


NO_RUST_CALLS = "--no-call-analysis=rust"
OSV_OK = (0, 1, 128)  # 1: found something; 128 with no output: no lockfiles to check


def osv_cmd(root: str) -> list[str]:
    """Go's call check stays on (it is the default); Rust's is kept off by name, as it builds the
    code and runs the build scripts of dependencies."""
    return ["osv-scanner", "scan", "source", "-r", "--format", "json", NO_RUST_CALLS, root]


def osv_step(
    repo: str, root: str, box: list[ExploitData], left_out: dict[str, int] | None = None
) -> Callable[[str], list[FindingIn]]:
    def parse(raw: str) -> list[FindingIn]:
        # Exit 128 with no output: the repo has no lockfiles to check.
        report = json.loads(raw) if raw.strip() else {}
        cves = code_deps.osv_cves(report)
        vulnrichment.fill_for_scan(cves)  # CISA's notes on these CVEs, when not kept yet
        box[0] = exploit_data.load(cves)
        found = code_deps.osv_findings(report, repo, root, box[0], left_out)
        return found + code_deps.exploited_passed(box[0], found)

    return parse


def _licence_step(into: list[dict[str, str]]) -> Callable[[str], list[FindingIn]]:
    def parse(raw: str) -> list[FindingIn]:
        into.extend(code_licenses.trivy_entries(json.loads(raw)))
        return []  # the findings come after, with npm's lockfile licences added

    return parse


def make_sbom(
    repo: str, root: str, npm: list[dict[str, str]], dev: set[tuple[str, str, str]] | None = None
) -> tuple[dict[str, Any] | None, str]:
    """trivy's CycloneDX SBOM of the clone, and what happened, for the scanners list. Dev
    packages are in it (--include-dev-deps) so the Inventory can say which are dev only."""
    cmd = ["trivy", "fs", "--format", "cyclonedx", "--scanners", "license"]
    cmd += ["--include-dev-deps", *TRIVY_OFFLINE, root]
    try:
        raw = run_tool(cmd)
    except (RuntimeError, subprocess.TimeoutExpired) as exc:
        return None, f"failed: {str(exc)[:200]}"
    if raw is None:
        return None, "not installed"
    try:
        doc = code_licenses.sbom_doc(raw, repo, root, npm, dev)
    except ValueError as exc:
        return None, f"unreadable output: {str(exc)[:200]}"
    packages, licenses = code_licenses.sbom_counts(doc)
    return doc, f"ran: {packages} packages, {licenses} licences"


def repo_source(ctx: JobContext) -> Source:
    """The app's linked repo on its host: GitHub is cloned, the others come as an archive."""
    if ctx.app.repo and host_key(ctx.app) != GITHUB:
        return code_archive.archive_source(ctx)
    return github_source(ctx)


def run_code_scan(ctx: JobContext) -> None:
    app = ctx.app
    uploaded = ctx.job.payload.get("upload_id") is not None
    source: Source = code_upload.UploadSource(ctx) if uploaded else repo_source(ctx)
    repo = source.label
    findings: list[FindingIn] = []
    scanners: dict[str, str] = {}
    unchecked: list[str] = []
    intel = [ExploitData()]  # filled in by the OSV step
    licences: list[dict[str, str]] = []
    work = Path(tempfile.mkdtemp(prefix="secflash-code-", dir=scratch()))
    try:
        repo_dir, sha = source.fetch(work / "repo")
        root = str(repo_dir)
        include = parse_repo_patterns(app.repo_include)
        ignore_file = read_ignore_file(repo_dir)
        exclude = parse_repo_patterns(app.repo_exclude) + ignore_file
        # Development files are left out too (core.repo_scope): the readers that make findings
        # skip them. What the repo uses and its routes are read as before (they aren't findings).
        dev_files = dev_excludes(include)
        skip = exclude + dev_files
        npm = code_licenses.npm_entries(repo_dir)
        left_out: dict[str, int] = {}  # key scanner matches judged not to be secrets
        keys = secret_tool.name()  # betterleaks, or gitleaks where only that is installed
        # Key checks (Settings, off unless an admin turned them on): each key found is sent to
        # the service that issued it, to ask whether it still works. Only Betterleaks can.
        ask = scan_options.key_checks(ctx.db) and secret_tool.can_validate()
        # Never asked about: kinds of key whose issue was marked expected (a planted decoy).
        quiet = scan_options.quiet_key_rules(ctx.db, app.id, app.parent_id) if ask else set()
        not_packages: dict[str, int] = {}  # OSV rows that aren't a dependency at that version
        steps: list[tuple[str, tuple[str, ...], list[str], Callable[[str], list[FindingIn]]]] = [
            (
                "osv-scanner",
                ("code.dependency", "code.exploited", "code.malicious"),
                osv_cmd(root),
                osv_step(repo, root, intel, not_packages),
            ),
            (
                keys,
                ("code.secret.",),
                *source.secret_step(
                    repo_dir, left_out, lambda file: path_in_scope(file, include, exclude), ask
                ),
            ),
            (
                "trivy",
                ("code.config.",),
                ["trivy", "config", "--format", "json", "--quiet", root],
                lambda raw: trivy_findings(json.loads(raw), repo),
            ),
            (
                # Offline: package metadata only, no vulnerability database, no lookups.
                "trivy licences",
                ("code.license.",),
                ["trivy", "fs", "--format", "json", "--scanners", "license", *TRIVY_OFFLINE, root],
                _licence_step(licences),
            ),
        ]  # fmt: skip
        for name, prefixes, cmd, parse in steps:
            runs = secret_tool.split_validation(cmd, quiet) if name == keys else [cmd]
            try:
                ok = OSV_OK if name == "osv-scanner" else (0, 1)
                raws = [run_tool(c, ok_codes=ok) for c in runs]
                if None in raws or len(raws) == 1:
                    raw = None if None in raws else raws[0]
                else:
                    raw = secret_tool.merged(r or "" for r in raws)
            except (RuntimeError, subprocess.TimeoutExpired) as exc:
                scanners[name] = f"failed: {str(exc)[:200]}"
                unchecked += prefixes
                continue
            if raw is None:
                scanners[name] = "not installed"
                unchecked += prefixes
                continue
            try:
                found = parse(raw)
            except (ValueError, KeyError) as exc:
                scanners[name] = f"unreadable output: {exc}"
                unchecked += prefixes
                continue
            findings += found
            if name == "trivy licences":
                scanners[name] = f"ran: {len(licences)} package licences"
            else:
                scanners[name] = f"ran: {sum(f.severity != 'ok' for f in found)} found"
                if name == keys and left_out:
                    why = ", ".join(f"{n} {r}" for r, n in sorted(left_out.items()))
                    scanners[name] += f"; left out as not secrets: {why}"
                if name == keys and ask:
                    said = [f.evidence.get(code_secrets.KEY_STATUS) for f in found]
                    scanners[name] += f"; {secret_tool.checked_note(said) or 'keys checked: none'}"
                if name == "osv-scanner" and not_packages:
                    why = ", ".join(f"{n} {r}" for r, n in sorted(not_packages.items()))
                    scanners[name] += f"; left out: {why}"
        no_lock = code_lockfiles.missing(repo_dir, include, skip)
        not_read = code_lockfiles.not_read(repo_dir, no_lock)
        if no_lock:
            scanners["lockfiles"] = code_lockfiles.note(no_lock)
        if no_lock and "code.dependency" not in unchecked:
            # OSV-Scanner reads lockfiles only: these folders get one written from package.json.
            ranged, ranges_note = code_deps_ranges.scan(
                repo, repo_dir, no_lock, work, lambda c: run_tool(c, ok_codes=OSV_OK), intel[0]
            )
            findings += ranged
            if ranges_note:
                scanners["osv-scanner"] = f"{scanners.get('osv-scanner', 'ran')}; {ranges_note}"
        sbom, scanners["trivy sbom"] = make_sbom(
            repo, root, npm, code_dev_only.dev_packages(repo_dir)
        )
        # npm's lockfile names licences that trivy can't see without node_modules. Where a
        # lockfile names none, a registry's stored answer fills in; the rest is "not known".
        gaps = licence_gaps.read(sbom, latest.known_licences(ctx.db))
        entries = licences + npm + gaps.entries
        found = code_licenses.license_findings(entries, repo, include, skip)
        findings += found
        if "code.license." not in unchecked:
            findings += code_licenses.passed_items(found, gaps.unknown_total, gaps.note())
        if "code.dependency" not in unchecked and not intel[0].has_kev:
            unchecked.append("code.exploited")  # no KEV list: an exploited hole may still be there
        go_cache = Path(get_settings().data_dir) / "go-cache"
        patterns = code_patterns.scan(repo_dir, repo, sha, include, skip, work, go_cache)
        findings += patterns.findings
        scanners.update(patterns.scanners)
        stack, scanners["repo scan"] = repo_scan.scan(repo_dir, include, exclude)
        routes, scanners["route reading"] = code_routes.scan(repo_dir, include, exclude)
        route_map, scanners["noir"] = code_route_map.scan(repo_dir, work, include, exclude)
        reach, scanners["package use"] = code_reach.scan(repo_dir, include, skip)
        workflows = code_workflows.scan(repo_dir, repo, sha, work)
        findings += workflows.findings
        scanners[code_workflows.TOOL] = workflows.status
        # Model files, GitLab/Azure/Tekton pipelines and MCP tool text (code_more).
        more = code_more.scan(repo_dir, repo, sha, include, skip, work)
        findings += more.findings
        scanners.update(more.scanners)
        text = code_text.read(repo_dir, repo, sha, include, skip, findings)
        findings += text.findings
        scanners.update(text.scanners)
        ai = code_ai.scan(repo_dir, repo, sha, include, skip, exclude, sbom)
        findings += ai.findings
        scanners["AI in the code"] = ai.status
        # The mobile check reads an iOS app's Swift: the pattern scan stops naming it as not read.
        patterns.read_elsewhere(text.languages)
        scanners.pop(code_patterns.NOT_CHECKED, None)
        scanners.update(patterns.scanners)
        deep = scan_options.deep_image_scans(ctx.db)
        setup = cloud_setup.scan(repo_dir, repo, sha, include, skip, findings, work, deep)
        findings += setup.findings
        scanners["setup files"] = setup.status
        if setup.images_status:
            scanners["base images"] = setup.images_status  # what reading them cost
    finally:
        shutil.rmtree(work, ignore_errors=True)
    # Rank dependency holes by what ships: this scan's SBOM says what is dev only (else the stored
    # inventory does), and retire.js's libraries say what the live site serves.
    dev, live = inventory.exposure_keys(ctx.db, app.parent_id or app.id)
    if sbom is not None:
        dev = inventory.dev_keys(sbom)
    findings = code_deps.rank_by_exposure(findings, dev, live, inventory.norm_name)
    findings = code_reach.rank(findings, reach)  # does the repo's own code import the package
    kept = [f for f in findings if reported(f.check_id, f.evidence, include, exclude, dev_files)]
    in_dev = sum(in_scope(f.evidence, include, exclude, f.check_id) for f in findings) - len(kept)
    kept = by_place(kept, dev_files)
    kept = source.tidy(kept)
    sbom_info: dict[str, Any] | None = None
    if sbom is not None:
        # In the scan's transaction: a cancelled scan rolls it back with the rest. One too big
        # to keep isn't stored; the result says so.
        counts = code_licenses.sbom_counts(sbom)
        stored = sbom_service.store(ctx.db, app.id, repo, sha, sbom, counts)
        sbom_info = {"packages": counts[0], "licenses": counts[1], "stored": stored}
        sbom_info |= {"no_licence": gaps.unknown, "registry_licences": len(gaps.entries)}
        if stored:
            inventory.update_app_sbom(ctx.db, app, sbom)
    # A key's one row takes over the rows stored per place before keys were grouped, so the
    # change of shape shows as neither "fixed" nor "new". Then the lists of places are cut.
    cancel.check()
    finding_adopt.adopt_places(ctx.db, app, SOURCE, kept)
    kept = code_secrets.cap_places(kept)
    # The first scan that rates data paths after one that didn't: its rises to critical are old
    # issues rated anew, not issues that got worse, so they don't alert (rating.py).
    before = latest_result(ctx.db, app.id, SOURCE)
    if rating.first_rating(before.data if before else None):
        rating.mark_quiet(kept)
    save(
        ctx,
        SOURCE,
        kept,
        {
            **source.result(sha),
            "scanners": scanners,
            "scope": {
                "include": include,
                "exclude": exclude,
                "from_ignore_file": len(ignore_file),
                "hidden": len(findings) - len(kept),
                # Of those, the ones left out because their file is a development file.
                "dev_files": in_dev,
            },
            "patterns": patterns.stats,
            "exploit_data": intel[0].summary(),
            "sbom": sbom_info,
            "repo_scan": stack,
            # The mobile frameworks found in the repo, for Inventory's tech stack.
            "mobile": text.mobile,
            # The API routes the repo declares, method and path only (worker.jobs.code_routes).
            "routes": routes,
            # Noir's routes with parameters and places, and the OpenAPI file's operations.
            "route_map": route_map,
            # The AI SDKs, models, frameworks, agent tools and MCP servers (worker.jobs.code_ai).
            "ai": ai.data,
            # Folders whose packages weren't read, with what they declare (Inventory shows them).
            "not_read": not_read,
            "not_read_total": len(no_lock),
            "not_checked": [{"folder": d, "why": "no lockfile"} for d in no_lock[:50]],
            # What else wasn't read whole, for the notes (core.scan_notes): the package-use pass
            # cut short, and the files each text reader left out.
            "package_use": {"capped": True, "max_files": code_reach.MAX_FILES}
            if reach is not None and reach.capped
            else None,
            "text_unread": {**text.unread(), **more.unread()},
            # Hosting config, Dockerfiles, compose files and base images (worker.jobs.cloud_setup).
            "setup": setup.data,
        },
        unchecked_checks=unchecked,
        # Pattern issues whose tool didn't run or whose file wasn't read stay open (code_patterns).
        keep_open=lambda f: (
            patterns.keep_open(f.check_id, f.evidence)
            or workflows.keep_open(f.check_id, f.evidence)
            or more.keep_open(f.check_id, f.evidence)
            or text.keep_open(f.check_id, f.evidence)
            or setup.keep_open(f.check_id, f.evidence)
            or ai.keep_open(f.check_id, f.evidence)
        ),
        # A file taken out of scope wasn't looked at: its issues aren't "fixed", they move to
        # Ignored with that as the reason, and open again when the file is back in scope.
        out_of_scope=lambda f: not reported(f.check_id, f.evidence, include, exclude, dev_files),
    )
    source.saved(ctx, app, sha)


def scratch() -> str:
    d = Path(get_settings().data_dir) / "code-scan"
    d.mkdir(parents=True, exist_ok=True)
    return str(d)
