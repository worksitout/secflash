"""Tests for the confidence rules: one table per kind of finding (check id, evidence, the level
and a piece of the reason), old and broken evidence shapes, unknown kinds and the file kinds.

Uses: core.confidence, core.confidence_facts. Used by: pytest.
"""

from typing import Any

import pytest

from core.confidence import KINDS, PLAUSIBLE, PROVEN, STRONG, WEAK, WORDS, assess, kind_of, word
from core.confidence_facts import place_kind

LOCK = {"package": "lodash", "version": "4.17.20", "lockfile": "pnpm-lock.yaml"}
FLOW = {"flows": [{"line": 41, "steps": [{"kind": "source", "file": "a.ts", "line": 3}]}]}

# (check id, evidence, level, words the reason holds, words the hint holds)
CASES: list[tuple[str, Any, int, str, str]] = [
    # Packages with known holes
    ("code.dependency", {**LOCK, "on_live_site": True, "code_use": "none"}, PROVEN, "live", ""),
    (
        "code.dependency",
        {**LOCK, "dev_file": True, "code_use": "imported"},
        WEAK,
        "development",
        "",
    ),
    ("code.dependency", {**LOCK, "dev_only": True}, WEAK, "dev-only", ""),
    ("code.dependency", {**LOCK, "code_use": "none"}, WEAK, "nothing in the app imports", ""),
    ("code.dependency", {**LOCK, "code_use": "build"}, WEAK, "only the build", ""),
    (
        "code.dependency",
        {**LOCK, "code_use": "imported", "lowered": "other part"},
        PLAUSIBLE,
        "not the part",
        "live site",
    ),
    (
        "code.dependency",
        {**LOCK, "code_use": "imported", "imported_in": ["lib/merge.ts"]},
        STRONG,
        "pnpm-lock.yaml; imported in lib/merge.ts",
        "Not seen on the live site",
    ),
    ("code.dependency", {**LOCK, "code_use": "unknown"}, PLAUSIBLE, "not known", "import"),
    ("code.dependency", LOCK, PLAUSIBLE, "not known", ""),  # before code_use was stored
    ("code.exploited", {**LOCK, "code_use": "imported"}, STRONG, "imported in your code", ""),
    ("code.malicious", LOCK, STRONG, "malicious", ""),
    ("code.license.copyleft", {"license": "GPL-3.0"}, STRONG, "licence", ""),
    # Risky code patterns
    ("code.pattern.sql", {"file": "tests/db_test.py", **FLOW}, WEAK, "a test file", ""),
    ("code.pattern.sql", {"file": "scripts/seed.py"}, WEAK, "helper script", ""),
    ("code.pattern.sql", {"file": "x.py", "helper_folder": "tools"}, WEAK, "helper script", ""),
    ("code.pattern.sql", {"file": "app/api/route.ts", **FLOW}, STRONG, "followed", "attack"),
    (
        "code.pattern.sql",
        {"file": "app/api/route.ts", "tools": ["opengrep", "eslint"]},
        PLAUSIBLE,
        "Two tools",
        "traced",
    ),
    (
        "code.pattern.sql",
        {"file": "app/api/route.ts", "tools": ["eslint"]},
        PLAUSIBLE,
        "no path",
        "",
    ),
    ("code.pattern.sql", {"file": "a.ts", "flows": [{"steps": []}, "x"]}, PLAUSIBLE, "no path", ""),
    (  # helper code inside the repo, marked by the pattern scan
        "code.pattern.shell",
        {"file": "pkg/x-cli/src/run.ts", "helper_folder": "pkg/x-cli", "helper_kind": "cli"},
        WEAK,
        "pkg/x-cli/src/run.ts, part of a command-line tool",
        "",
    ),
    (
        "code.pattern.shell",
        {"file": "site/compiler/pack.js", "helper_folder": "site/compiler", "helper_kind": "build"},
        WEAK,
        "a build script",
        "",
    ),
    (
        "code.pattern.sql",
        {"file": "apps/web/scripts/seed.js", "helper_folder": "apps/web/scripts", "helper_kind": 7},
        WEAK,
        "a helper script",
        "",
    ),
    # HTML set from a value, by one tool, with no traced path: mostly the app's own clean HTML
    (
        "code.pattern.xss",
        {"file": "src/view.js", "tools": ["eslint"], "rules": ["sf/html-from-values"]},
        WEAK,
        "HTML is built from a value in src/view.js; where the value comes from was not traced",
        "traced",
    ),
    (
        "code.pattern.xss",
        {"file": "app/views.py", "tools": ["bandit"], "rules": ["B308", "B703"]},
        WEAK,
        "HTML is built from a value",
        "",
    ),
    (  # traced from the request: as before
        "code.pattern.xss",
        {"file": "src/view.js", "tools": ["opengrep"], "rules": ["sf-js-xss"], **FLOW},
        STRONG,
        "followed",
        "",
    ),
    (  # two tools: as before
        "code.pattern.xss",
        {
            "file": "src/view.js",
            "tools": ["eslint", "opengrep"],
            "rules": ["sf-js-xss", "sf/html-from-values"],
        },
        PLAUSIBLE,
        "Two tools",
        "",
    ),
    (  # a rule that is not about a value (escaping switched off) keeps its level
        "code.pattern.xss",
        {"file": "app/render.py", "tools": ["bandit"], "rules": ["B701"]},
        PLAUSIBLE,
        "no path",
        "",
    ),
    (
        "code.pattern.xss",
        {"file": "app/render.py", "tools": ["bandit"], "rules": ["B308", "B701"]},
        PLAUSIBLE,
        "no path",
        "",
    ),
    ("code.pattern.xss", {"file": "src/view.js"}, PLAUSIBLE, "no path", ""),  # an old row
    (  # the same rule name under another category changes nothing
        "code.pattern.sql",
        {"file": "src/db.js", "tools": ["eslint"], "rules": ["sf/html-from-values"]},
        PLAUSIBLE,
        "no path",
        "",
    ),
    # Keys in code
    (
        "code.secret.generic-api-key",
        {"rule": "generic-api-key", "file": "tests/fixtures/config.json"},
        WEAK,
        "tests/fixtures/config.json, a test file",
        "",
    ),
    ("code.secret.aws-access-token", {"file": ".env.example"}, WEAK, "an example file", ""),
    ("code.secret.aws-access-token", {"file": "README.md"}, WEAK, "a documentation file", ""),
    (
        "code.secret.generic-api-key",
        {"rule": "generic-api-key", "file": "src/config.ts"},
        PLAUSIBLE,
        "No provider format",
        "provider",
    ),
    (
        "code.secret.aws-access-token",
        {"rule": "aws-access-token", "file": "src/config.ts"},
        STRONG,
        "aws access token format and sits in src/config.ts",
        "live site",
    ),
    (  # one place in real code keeps a key out of the weak level
        "code.secret.aws-access-token",
        {"file": "tests/a.py", "places": [{"file": "tests/a.py"}, {"file": "src/b.py"}]},
        STRONG,
        "format",
        "",
    ),
    # Database and route rules read from the repo
    (
        "code.rule.rls_off",
        {"file": "supabase/migrations/1.sql"},
        STRONG,
        "SQL files",
        "live database",
    ),
    (
        "code.rule.definer_exposed",
        {"file": "supabase/migrations/2.sql"},
        STRONG,
        "SQL files",
        "live database",
    ),
    ("code.rule.service_key_client", {"file": "src/app.tsx"}, STRONG, "reaches the browser", ""),
    ("code.rule.no_auth", {"file": "app/api/pay/route.ts"}, PLAUSIBLE, "shared code", ""),
    ("code.rule.no_auth", {"file": "examples/pay/route.ts"}, WEAK, "an example file", ""),
    # Setup files
    ("code.config.DS002", {"file": "docker-compose.dev.yml"}, WEAK, "local development", ""),
    ("code.config.DS002", {"file": ".devcontainer/Dockerfile"}, WEAK, "local development", ""),
    ("code.config.DS002", {"file": "examples/Dockerfile"}, PLAUSIBLE, "may not be the file", ""),
    ("code.config.DS002", {"file": "Dockerfile"}, STRONG, "Dockerfile", ""),
    ("code.workflow.unpinned", {"file": ".github/workflows/ci.yml"}, STRONG, "workflow", ""),
    ("code.image.holes", {"file": "Dockerfile", "image": "node:18"}, STRONG, "image", ""),
    ("code.image.keys", {"file": "Dockerfile"}, PLAUSIBLE, "shape of a key", "not tried"),
    ("code.image.setup", {"file": "Dockerfile"}, STRONG, "build steps", ""),
    ("code.hosting.headers", {"file": "vercel.json"}, STRONG, "vercel.json", ""),
    ("code.mobile.cleartext", {"file": "android/app/src/main/AndroidManifest.xml"}, STRONG, "", ""),
    ("code.future_kind", {"file": "src/a.py"}, PLAUSIBLE, "No confidence rules", ""),
    # Deep scan
    ("zap.10038", {"confidence": "1", "possible": True}, WEAK, "Low", ""),
    ("zap.10038", {"possible": True}, WEAK, "unsure", ""),
    ("zap.10038", {"confidence": "2"}, PLAUSIBLE, "Medium", ""),
    ("zap.10038", {"confidence": "3", "scan_type": "passive"}, STRONG, "High", "look-only"),
    ("zap.40012", {"confidence": 3, "scan_type": "active"}, STRONG, "attack request", "not stored"),
    ("zap.40012", {"confidence": "4", "mode": "full"}, STRONG, "attack request", ""),
    ("zap.10038", {"confidence": "High"}, STRONG, "High", ""),
    ("zap.10038", {}, PLAUSIBLE, "without a confidence", ""),
    # Other site checks
    ("kev.CVE-2024-1", {"template": "CVE-2024-1"}, STRONG, "attackers", "not stored"),
    ("api.get_users", {"operation": "GET /users"}, STRONG, "API", "not stored"),
    ("exposed.env", {"status": 200}, PROVEN, "downloaded", ""),
    ("nuclei.git-config", {"extracted": ["ab…"]}, STRONG, "read values", ""),
    ("nuclei.tech-detect", {"extracted": []}, PLAUSIBLE, "matched", "not stored"),
    ("admin_panel.grafana", {"panel": "Grafana"}, STRONG, "recognisably", ""),
    ("access.other_account_can_read", {"proof": "marker"}, PROVEN, "Reproduced", ""),
    ("access.other_account_can_read", {"proof": "equivalent"}, PROVEN, "Reproduced", ""),
    ("access.open_without_login", {"proof": ""}, PROVEN, "no login", ""),
    ("access.same_for_other_account", {"possible": True, "proof": "marker"}, WEAK, "no proof", ""),
    ("access.other_account_can_read", {}, STRONG, "logged-in visit", "proof"),
    ("re.supabase_readable", {}, PROVEN, "every visitor", ""),
    ("re.api_no_rate_limit", {}, PLAUSIBLE, "burst", "later"),
    ("re.client_side_signing", {}, PLAUSIBLE, "pattern", ""),
    ("lookalike.registered", {"count": 4, "with_mail": 2}, PLAUSIBLE, "2 of them", "intent"),
    ("lookalike.registered", {"count": 4, "with_mail": 0}, WEAK, "only registered", ""),
    ("surface.cve.1.2.3.4", {"cves": ["CVE-1"]}, PLAUSIBLE, "version", "patched"),
    ("surface.dangling_cname", {}, STRONG, "DNS record", "claim"),
    ("surface.ports.1.2.3.4", {"ports": [22]}, PROVEN, "port", ""),
    ("waf.none", {}, PLAUSIBLE, "No sign", ""),
    ("privacy.data_outside_eu", {}, STRONG, "address database", ""),
    ("privacy.sent_before_choice", {}, PROVEN, "page visit", ""),
    # Read from the site's real answer: always proven
    ("headers.csp_unsafe_inline", {}, PROVEN, "site's own answer", ""),
    ("tls.cert_expiring", {}, PROVEN, "certificate", ""),
    ("domain.expiring", {}, PROVEN, "registration", ""),
    ("email.spf_missing", {}, PROVEN, "DNS", ""),
    ("dns.caa_missing", {}, PROVEN, "DNS", ""),
    ("cors.reflect_any", {}, PROVEN, "test requests", ""),
    ("cookies.weak_flags", {}, PROVEN, "page visit", ""),
    ("mixed_content", {}, PROVEN, "page visit", ""),
    ("keys.stripe-access-token", {"key": "sk_…"}, PROVEN, "script", ""),
    ("libs.jquery", {"library": "jquery", "version": "1.2"}, PROVEN, "version", ""),
    ("build.debuggable", {}, PROVEN, "build file", ""),
    ("speed.lcp", {}, PROVEN, "PageSpeed", ""),
    ("crux.largest_contentful_paint", {}, PROVEN, "real visits", ""),
    ("uptime.down", {}, PROVEN, "uptime", ""),
    ("load.slow_or_errors", {}, PROVEN, "load test", ""),
    # Hosting accounts
    ("cloud.supabase.advisor.x", {"advisor": "rls_disabled"}, PLAUSIBLE, "advisor", ""),
    ("cloud.hetzner.backups_off.web", {}, PROVEN, "API", ""),
    # Site content watch
    ("sitewatch.listed", {"list": "URLhaus"}, PROVEN, "The domain is on the URLhaus list.", ""),
    ("sitewatch.listed", {"list": "lists.example"}, PROVEN, "on the lists.example list", ""),
    ("sitewatch.offsite_form", {"posts_to": "x.example"}, STRONG, "host it posts to", "provider"),
    ("sitewatch.defaced", {"words": "hacked by"}, STRONG, "title or top heading", "post about"),
    ("sitewatch.not_same_site", {}, PLAUSIBLE, "between two looks", "redesign"),
    ("sitewatch.new_script_host", {"host": "cdn.x.example"}, PLAUSIBLE, "two looks", "tool you"),
    ("sitewatch.redirects_away", {}, PLAUSIBLE, "between two looks", "redesign"),
    # Kinds with no rules: a stated default, never proven
    ("server.port_open.22", {}, PLAUSIBLE, "No confidence rules", ""),
    ("threat.package", {}, PLAUSIBLE, "No confidence rules", ""),
    ("brand.new_check", {"possible": True}, WEAK, "unsure", ""),
    ("", {}, PLAUSIBLE, "No confidence rules", ""),
]


@pytest.mark.parametrize(("check_id", "evidence", "level", "reason", "hint"), CASES)
def test_rule_table(check_id: str, evidence: Any, level: int, reason: str, hint: str) -> None:
    got = assess(check_id, "medium", evidence)
    assert (WORDS[got.level], got.reason) == (WORDS[level], got.reason)
    assert reason in got.reason
    assert hint in got.hint
    assert got.reason.endswith(".") and "{" not in got.reason


@pytest.mark.parametrize(
    "evidence",
    [
        None,
        "a string",
        ["a", "list"],
        {"lockfile": None, "code_use": 7, "imported_in": "x", "flows": "no", "places": [1, None]},
        {"file": {"not": "a string"}, "tools": "eslint", "confidence": {}, "with_mail": "many"},
        {"imported_in": [None], "code_use": "imported", "lockfile": ["x"], "possible": "yes"},
    ],
)
def test_old_and_broken_evidence_never_raises(evidence: Any) -> None:
    for kind in KINDS:
        got = assess(kind.prefixes[0] + "x", "medium", evidence)
        assert got.level in WORDS and got.reason


def test_every_kind_ends_with_a_rule_that_always_matches() -> None:
    for kind in KINDS:
        assert kind.rules[-1].when(None) is True, kind.name  # type: ignore[arg-type]


def test_confidence_ignores_severity() -> None:
    ev = {**LOCK, "code_use": "imported"}
    assert assess("code.dependency", "critical", ev) == assess("code.dependency", "info", ev)


def test_longest_reason_is_one_line() -> None:
    got = assess("code.dependency", "medium", {"lockfile": "a/" * 400, "code_use": "none"})
    assert len(got.reason) < 200 and "\n" not in got.reason


def test_kind_of_and_word() -> None:
    assert kind_of("code.pattern.sql").name == "Risky code patterns"
    assert kind_of("code.other").name == "Other code findings"
    assert kind_of("nothing.known").name == "Unknown"
    assert [word(n) for n in (4, 3, 2, 1, None, 0)] == [
        "proven",
        "strong",
        "plausible",
        "weak",
        "plausible",
        "plausible",
    ]


@pytest.mark.parametrize(
    ("path", "kind"),
    [
        ("src/app.ts", ""),
        ("app/templates/login.html", ""),
        ("android/app/build.gradle", ""),
        ("tests/unit/a.py", "a test file"),
        ("src/a.test.ts", "a test file"),
        ("pkg/db_test.go", "a test file"),
        ("challenge/tests.py", "a test file"),  # Django's test module
        ("app/contests.py", ""),
        ("e2e/login.ts", "a test file"),
        ("docker-compose.dev.yml", "a development file"),
        ("Dockerfile.dev", "a development file"),
        ("node_modules/x/index.js", "a generated or vendored file"),
        ("public/app.min.js", "a generated or vendored file"),
        ("examples/basic/main.py", "an example file"),
        (".env.example", "an example file"),
        ("docs/setup.md", "a documentation file"),
        ("docs/site/wiki/build.mjs", "a file in a docs folder"),  # a build script, not docs
        ("docs/site/wiki/notes/a.md", "a documentation file"),
        ("scripts/release.sh", "a helper script"),
        ("", ""),
    ],
)
def test_place_kind(path: str, kind: str) -> None:
    assert place_kind(path) == kind
