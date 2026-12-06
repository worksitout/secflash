"""Builds the ZAP Automation Framework plan: spider, passive wait, active scan for full mode, the
test account, scan scope, custom header and report jobs, with each per-scan option from
core.zap_options mapped to its plan field. Pure functions, for tests.
Uses: core.zap_options. Used by: worker.jobs.zap.
"""

import re
from pathlib import Path
from typing import Any

from core import zap_options

# Rule 19's deny-list. A logged-in scan acts as a real user, so these would really happen.
DENY_WORDS = ("logout", "delete", "cancel", "unsubscribe", "pay", "checkout")


def _deny_regex(base: str) -> str:
    """Any URL under the app with a deny-list word after the host. ZAP's regexes are Java's and
    must match the whole URL; a word in the app's own host name doesn't count."""
    return re.escape(base) + "/.*(?i:" + "|".join(DENY_WORDS) + ").*"


def _scope_regex(base: str, glob: str) -> str:
    """Turn a scan-scope path glob into a ZAP context URL regex. `*` becomes `.*`; a pattern with
    no trailing wildcard also covers everything under it (so `/admin` matches `/admin/users`)."""
    g = glob if glob.startswith("/") else "/" + glob
    body = ".*".join(re.escape(part) for part in g.split("*"))
    if not g.endswith("*"):
        body += "(/.*)?"
    return re.escape(base) + body


def build_plan(
    app_url: str,
    host: str,
    *,
    mode: str,
    proxy_host: str,
    proxy_port: int,
    report_path: str,
    passive_report_path: str | None = None,
    max_minutes: int = 10,
    ajax: bool = False,
    strength: str = "medium",
    speed: str = zap_options.DEFAULT_SPEED,
    tech: list[str] | None = None,
    tests: list[str] | None = None,
    sensitivity: str = zap_options.DEFAULT_SENSITIVITY,
    graphql: str | None = None,
    test_login_url: str | None = None,
    test_login_user: str | None = None,
    test_login_pass: str | None = None,
    test_login_type: str = "form",
    openapi: str | None = None,
    include: list[str] | None = None,
    exclude: list[str] | None = None,
    custom_header: tuple[str, str] | None = None,
    logged_in: bool = False,
) -> dict[str, Any]:
    """Build the ZAP Automation Framework plan. zap_full adds an active scan; both go through the
    guarded proxy and stay inside the app's host. The app's scan scope (include/exclude path
    globs) becomes the context's include/exclude paths, so ZAP never leaves the chosen pages.
    logged_in adds the deny-list (logout, delete, cancel, unsubscribe, pay, checkout) to them.
    passive_report_path (full only) adds a report written before the active scan starts: every
    alert in it came from a passive rule, which tells passive findings from active ones.

    The per-scan options (values as cleaned by core.zap_options) map to these plan fields, each
    checked against ZAP's Automation Framework docs:
    - speed: spider `threadCount`, spiderAjax `numberOfBrowsers`, activeScan `threadPerHost` and
      `delayInMs`. https://www.zaproxy.org/docs/desktop/addons/spider/automation/
      https://www.zaproxy.org/docs/desktop/addons/ajax-spider/automation/
      https://www.zaproxy.org/docs/desktop/addons/automation-framework/job-ascan/
    - tech: env.contexts[].technology.exclude (tech names per https://www.zaproxy.org/techtags/).
      https://www.zaproxy.org/docs/desktop/addons/automation-framework/environment/
    - strength, sensitivity, tests: activeScan policyDefinition `defaultStrength` (Low, Medium,
      High), `defaultThreshold` (Low, Medium, High) and `rules` entries {id, threshold: Off}.
      https://www.zaproxy.org/docs/desktop/addons/automation-framework/job-ascan/
    - graphql: the GraphQL add-on's `graphql` job, `endpoint` (schema by introspection).
      https://www.zaproxy.org/docs/desktop/addons/graphql-support/automation/
    - custom_header (name, value): the app's custom request header (core.request_header), a
      `replacer` rule that adds it only to URLs on the app's own origin (an anchored regex), so
      ZAP never sends it to another host or after a redirect away.
      https://www.zaproxy.org/docs/desktop/addons/replacer/automation/
    """
    pace = zap_options.SPEEDS.get(speed, zap_options.SPEEDS[zap_options.DEFAULT_SPEED])
    base = app_url.rstrip("/")
    include_paths = [_scope_regex(base, g) for g in (include or [])] or [re.escape(base) + ".*"]
    context: dict[str, Any] = {
        "name": "target",
        "urls": [base],
        "includePaths": include_paths,
    }
    exclude_paths = [_scope_regex(base, g) for g in (exclude or [])]
    if logged_in:
        exclude_paths.append(_deny_regex(base))
    if exclude_paths:
        context["excludePaths"] = exclude_paths
    if tech_out := zap_options.tech_excludes(tech):
        # Technologies the app doesn't use: ZAP skips the rules that only apply to them.
        context["technology"] = {"exclude": tech_out}
    jobs: list[dict[str, Any]] = []
    replace: list[dict[str, Any]] = []
    if custom_header is not None:
        replace.append(
            {
                "description": "custom request header",
                "url": "^" + re.escape(base) + "([/?#].*)?$",
                "matchType": "req_header",
                "matchString": custom_header[0],
                "matchRegex": False,
                "replacementString": custom_header[1],
                "tokenProcessing": False,
            }
        )
    if test_login_type == "header" and test_login_pass:
        # A header token: the username field holds the header's name, the password its value.
        # Added only to the app's own URLs, so the token never goes anywhere else.
        replace.append(
            {
                "description": "test account",
                "url": re.escape(base) + "(/.*)?",
                "matchType": "req_header",
                "matchString": test_login_user or "Authorization",
                "matchRegex": False,
                "replacementString": test_login_pass,
                "tokenProcessing": False,
            }
        )
    elif test_login_url and test_login_user and test_login_pass:
        context["authentication"] = {
            "method": "json" if test_login_type == "json" else "form",
            "parameters": {"loginPageUrl": test_login_url, "loginRequestUrl": test_login_url},
            "verification": {"method": "poll", "pollUrl": base},
        }
        context["users"] = [
            {
                "name": "test",
                "credentials": {"username": test_login_user, "password": test_login_pass},
            }
        ]

    if replace:
        jobs.append({"type": "replacer", "rules": replace})
    jobs.append(
        {
            "type": "spider",
            "parameters": {
                "context": "target",
                "url": base + "/",
                "maxDuration": max(1, max_minutes // 2),
                "threadCount": pace.spider_threads,
            },
        }
    )
    if ajax:
        jobs.append(
            {
                "type": "spiderAjax",
                "parameters": {
                    "context": "target",
                    "url": base + "/",
                    "maxDuration": max(1, max_minutes // 3),
                    "numberOfBrowsers": pace.ajax_browsers,
                },
            }
        )
    if openapi:
        jobs.append(
            {
                "type": "openapi",
                "parameters": {
                    "apiUrl" if openapi.startswith("http") else "apiFile": openapi,
                    "context": "target",
                },
            }
        )
    if graphql:
        jobs.append({"type": "graphql", "parameters": {"endpoint": graphql}})
    jobs.append({"type": "passiveScan-wait", "parameters": {"maxDuration": 3}})
    if mode == "full":
        if passive_report_path:
            jobs.append(_report_job(passive_report_path))
        policy: dict[str, Any] = {
            "defaultStrength": zap_options.STRENGTHS.get(strength, "Medium"),
            "defaultThreshold": zap_options.SENSITIVITY.get(sensitivity, "Medium"),
        }
        if off := zap_options.disabled_rules(tests):
            policy["rules"] = [{"id": rid, "threshold": "Off"} for rid in off]
        jobs.append(
            {
                "type": "activeScan",
                "parameters": {
                    "context": "target",
                    "maxRuleDurationInMins": 2,
                    "maxScanDurationInMins": max_minutes,
                    "threadPerHost": pace.scan_threads,
                    "delayInMs": pace.delay_ms,
                },
                "policyDefinition": policy,
            }
        )
    jobs.append(_report_job(report_path))
    return {
        "env": {
            "contexts": [context],
            "parameters": {"failOnError": False, "progressToStdout": True},
            # Route all of ZAP's traffic through the worker's guarded proxy.
            "proxy": {"hostname": proxy_host, "port": proxy_port},
        },
        "jobs": jobs,
    }


def _report_job(path: str) -> dict[str, Any]:
    return {
        "type": "report",
        "parameters": {
            "template": "traditional-json",
            "reportDir": str(Path(path).parent),
            "reportFile": Path(path).stem,
        },
    }
