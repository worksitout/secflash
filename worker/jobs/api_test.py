"""API testing: fuzz the app's API from its OpenAPI spec with Schemathesis and turn failing
operations into findings. Bounded (few examples, hard timeout) so it can't run away on the shared
4 GB box, and routed through the SSRF-guarded proxy like the other target-hitting checks.

The spec is App settings' OpenAPI file: a URL, or a path in the connected GitHub repo (downloaded
with the token in a header, like the code scan's clone, into the job's temporary folder); without
one, the app's own /openapi.json.
Uses: subprocess (schemathesis), app.services.github, core.targets, worker.jobs.guard_proxy,
worker.jobs.save. Used by: worker.jobs (the api_test handler).
"""

import os
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET  # noqa: S405  # parses schemathesis's own JUnit, size-capped
from pathlib import Path

from app.models import App
from app.services.github import GitHubError, check_repo, file_bytes, safe_repo_path, token
from app.services.repo_hosts import github_repo
from core.findings import Category, FindingIn, Severity
from core.targets import TargetBlocked, check_url_resolved
from worker.jobs.base import NO_SITE, JobContext, JobSkipped, site_of
from worker.jobs.guard_proxy import GuardProxy, HostGuard
from worker.jobs.save import save

SOURCE = "api_test"
MAX_EXAMPLES = 15  # hypothesis examples per operation — small so a scan stays quick
TIMEOUT = 180  # seconds, hard ceiling
_MAX_BYTES = 2_000_000  # cap the report we read into memory


def _schema_url(app: App) -> str | None:
    """Where the OpenAPI spec lives when it isn't a repo file: the app's openapi_path when it's a
    URL, else the conventional /openapi.json on the app itself (FastAPI's default). None when the
    path names a repo file."""
    path = (app.openapi_path or "").strip()
    if path.startswith(("http://", "https://")):
        return path
    if path:
        return None
    if not app.url:
        raise JobSkipped(NO_SITE)
    return app.url.rstrip("/") + "/openapi.json"


def fetch_repo_schema(ctx: JobContext, work: Path) -> tuple[str, str]:
    """Download the repo's OpenAPI file (App settings' path) at the app's branch into `work`.
    Returns (the local file for schemathesis, "owner/name:path@branch" for the result). The token
    stays in the request header: never in a URL, a command line or a log."""
    app = ctx.app
    if not app.repo:
        raise JobSkipped(
            "the OpenAPI file is a path in the repo, but no repo is connected (App settings)"
        )
    if not github_repo(app):
        raise JobSkipped(
            "the OpenAPI file is read from a GitHub repo only; give its address (a URL) instead"
        )
    try:
        tok = token(ctx.db)
        path = safe_repo_path(app.openapi_path or "")
        branch = app.repo_branch or check_repo(tok, app.repo)["default_branch"]
        body = file_bytes(tok, app.repo, path, branch, max_bytes=_MAX_BYTES)
    except GitHubError as exc:
        raise JobSkipped(f"could not read the OpenAPI file from GitHub: {exc}") from exc
    # Keep the extension: schemathesis reads YAML or JSON by it.
    suffix = Path(path).suffix.lower()
    local = work / ("openapi" + (suffix if suffix in (".json", ".yaml", ".yml") else ".json"))
    local.write_bytes(body)
    return str(local), f"{app.repo}:{path}@{branch}"


def parse_schemathesis(junit_xml: str) -> list[FindingIn]:
    """Each JUnit testcase that has a <failure> or <error> is one finding, deduplicated by the
    operation name (e.g. 'GET /users'). A report that doesn't parse raises ValueError: reading
    it as "no failures" would close every open API issue."""
    findings: list[FindingIn] = []
    try:
        root = ET.fromstring(junit_xml)  # noqa: S314  # trusted tool output, size-capped
    except ET.ParseError as exc:
        raise ValueError(f"schemathesis report is not valid XML: {exc}") from exc
    seen: set[str] = set()
    for case in root.iter("testcase"):
        node = case.find("failure")
        if node is None:
            node = case.find("error")
        if node is None:
            continue
        op = (case.get("name") or case.get("classname") or "endpoint").strip() or "endpoint"
        if op in seen:
            continue
        seen.add(op)
        msg = (node.get("message") or (node.text or "")).strip()[:400]
        slug = "".join(c if c.isalnum() else "_" for c in op.lower())[:80].strip("_")
        findings.append(
            FindingIn(
                check_id=f"api.{slug or 'endpoint'}",
                category=Category.security,
                severity=Severity.medium,
                title=f"API operation failed a check: {op}",
                location=op,
                summary=msg or "Schemathesis found a problem with this operation.",
                evidence={"operation": op},
                fix="Review the operation against its OpenAPI spec: validate inputs, status "
                "codes and error handling.",
            )
        )
    return findings


def count_operations(junit_xml: str) -> int:
    """How many different operations the JUnit report ran (0 when it ran none)."""
    root = ET.fromstring(junit_xml)  # noqa: S314  # same trusted, size-capped report
    return len({(c.get("name") or c.get("classname") or "") for c in root.iter("testcase")})


def run_api_test(ctx: JobContext) -> None:
    app = ctx.app
    app_url, _ = site_of(app)
    try:
        check_url_resolved(app_url + "/", app.allowed_ports)
    except TargetBlocked as exc:
        raise JobSkipped(f"blocked by the SSRF guard: {exc}") from exc
    schemathesis_bin = shutil.which("schemathesis")
    if schemathesis_bin is None:
        raise JobSkipped("schemathesis is not installed in the worker")

    guard = HostGuard(list(app.allowed_ports or []))
    work = Path(tempfile.mkdtemp(prefix="secflash-api-"))
    report = work / "junit.xml"
    try:
        url = _schema_url(app)
        schema, schema_label = (url, url) if url else fetch_repo_schema(ctx, work)
        with GuardProxy(guard.allows, list(app.allowed_ports or [])) as proxy:
            env = {
                **os.environ,
                "HTTP_PROXY": proxy.server,
                "HTTPS_PROXY": proxy.server,
                "ALL_PROXY": proxy.server,
                "NO_PROXY": "",
            }
            proc = subprocess.run(  # noqa: S603
                [
                    schemathesis_bin,
                    "run",
                    schema,
                    "--url",
                    app_url.rstrip("/"),
                    "--proxy",
                    proxy.server,
                    "--max-examples",
                    str(MAX_EXAMPLES),
                    "--report",
                    "junit",
                    "--report-junit-path",
                    str(report),
                    "--output-sanitize",
                    "true",
                ],
                capture_output=True,
                text=True,
                timeout=TIMEOUT,
                check=False,
                env=env,
            )
        if report.exists() and report.stat().st_size > _MAX_BYTES:
            # Cutting it would leave broken XML; refuse rather than misread it.
            raise RuntimeError(f"schemathesis report is over {_MAX_BYTES // 1_000_000} MB")
        xml = report.read_text(encoding="utf-8") if report.exists() else ""
        if not xml:
            raise RuntimeError(
                f"schemathesis produced no report (exit {proc.returncode}): {proc.stderr[-200:]}"
            )
        try:
            findings = parse_schemathesis(xml)
        except ValueError as exc:
            raise RuntimeError(str(exc)) from exc
        operations = count_operations(xml)
        if operations == 0:
            # Nothing ran (no spec at that address, or one without operations): not a pass.
            note = (
                f"No API description found, or it lists no operations (looked at {schema_label}). "
                "Nothing was tested; older API issues stay open."
            )
            data = {"schema": schema_label, "operations": 0, "blocked": guard.blocked[:10]}
            data["limit"] = {"label": "Couldn't check", "note": note}
            save(ctx, SOURCE, [], data, unchecked_checks=["api."])
            return
        if not findings:
            findings = [
                FindingIn(
                    check_id="api.ok",
                    category=Category.security,
                    severity=Severity.ok,
                    title="API testing passed",
                    location=app_url,
                    summary=f"Schemathesis tried {operations} operation"
                    f"{'' if operations == 1 else 's'} and found none failing.",
                )
            ]
        save(
            ctx,
            SOURCE,
            findings,
            {
                "schema": schema_label,
                "operations": operations,
                "max_examples": MAX_EXAMPLES,
                "blocked": guard.blocked[:10],
            },
        )
    finally:
        shutil.rmtree(work, ignore_errors=True)
