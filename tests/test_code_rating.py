"""Tests for rating a pattern finding by what its data path reaches (worker.jobs.code_patterns.
rating): critical only for request data traced into SQL, a shell, code run or a template in the
app's own code; every other kind of call, every finding without a flow and every test, example,
fixture, seed, vendored or helper file stays where it was; a Weak finding never rises; the scan
marks helper code before it settles; a request read inside the call itself is a path of one
line and counts, also when another tool reported the line first; and the first scan after the
rule came in, or after its second version, marks its rises as quiet. The database side of a
quiet rise is in test_code_rating_alerts.py.

Uses: worker.jobs.code_patterns (rating, scan, to_findings), worker.jobs.code_scope,
core.confidence. Used by: pytest.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from core.confidence import WEAK, assess
from core.findings import QUIET_RISE, Category, FindingIn, Severity
from worker.jobs import code_patterns as cp
from worker.jobs import code_scope
from worker.jobs.code_patterns import flow, rating, tools
from worker.jobs.code_patterns.flow import SINK, SOURCE, STEP, Flow
from worker.jobs.code_patterns.tools import Hit, RunOut

REPO, SHA = "me/shop", "abc123def4567890"


def _flow(file: str = "app/views.py") -> Flow:
    return Flow(((SOURCE, file, 3), (STEP, file, 4), (SINK, file, 9)), names=("q",))


def _opengrep(rule: str, file: str = "app/views.py", traced: bool = True) -> Hit:
    return Hit("opengrep", rule, file, 9, flow=_flow(file) if traced else None)


def _one(*hits: Hit) -> FindingIn:
    (found,) = cp.to_findings(list(hits), REPO, SHA)[0]
    return found


# --- the rule, per category ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "rule",
    [
        "sf-py-sql",  # SQL text
        "sf-js-shell",  # a shell command
        "sf-rb-code",  # code run from text
        "sf-py-deserialize",  # an unsafe loader
        "sf-cs-deserialize",  # a loader for a type the request names
        "sf-php-include",  # a file run as code
    ],
)
def test_traced_into_a_call_an_outsider_controls_is_critical(rule: str) -> None:
    assert _one(_opengrep(rule)).severity == Severity.critical


@pytest.mark.parametrize(
    "rule",
    [
        "sf-py-path",  # file path
        "sf-js-ssrf",  # outgoing request
        "sf-rb-redirect",  # redirect
        "sf-py-xss",  # page output
        "sf-rb-massassign",  # every field writable
        "sf-php-extract",  # other
        "sf-ex-atom",  # other
    ],
)
def test_traced_into_any_other_call_stays_medium(rule: str) -> None:
    assert _one(_opengrep(rule)).severity == Severity.medium


@pytest.mark.parametrize(
    ("rule", "category"),
    [
        ("own-py-template", "template"),
        ("own-java-shell", "shell"),
        ("own-java-sql", "sql"),
        ("own-js-code", "exec"),
        ("own-java-deserialize", "exec"),
    ],
)
def test_our_own_rules_that_followed_the_value_rise_too(rule: str, category: str) -> None:
    found = _one(Hit("sfrules", rule, "app/views.py", 9, flow=_flow()))
    assert found.evidence["category"] == category and found.severity == Severity.critical


@pytest.mark.parametrize(
    "rule", ["own-js-nosql", "own-py-xpath", "own-js-ldap", "own-py-redirect", "own-java-path"]
)
def test_nosql_xpath_ldap_redirects_and_paths_stay_medium(rule: str) -> None:
    assert _one(Hit("sfrules", rule, "app/views.py", 9, flow=_flow())).severity == Severity.medium


def test_without_a_flow_nothing_changes() -> None:
    assert _one(_opengrep("sf-py-sql", traced=False)).severity == Severity.medium
    assert _one(Hit("bandit", "B608", "app/db.py", 4, "MEDIUM", "HIGH")).severity == "medium"
    assert _one(Hit("bandit", "B307", "app/x.py", 4, "MEDIUM", "HIGH")).severity == "medium"
    assert _one(Hit("gosec", "G701", "db.go", 4, "MEDIUM", "HIGH")).severity == "medium"
    assert _one(Hit("eslint", "sf/shell-command", "a.js", 4)).severity == "medium"
    # A value the tool itself calls low stays info, traced or not.
    assert _one(Hit("bandit", "B608", "a.py", 4, "LOW", "HIGH")).severity == "info"


def test_one_traced_place_raises_the_files_whole_finding() -> None:
    found = _one(Hit("bandit", "B608", "app/views.py", 2, "MEDIUM", "HIGH"), _opengrep("sf-py-sql"))
    assert found.severity == Severity.critical and found.evidence["lines"] == [2, 9]


@pytest.mark.parametrize(
    "steps",
    [
        [],
        [{"kind": "source", "file": "a.py", "line": 1}],  # one end only
        [{"kind": "step", "file": "a.py", "line": 1}, {"kind": "sink", "file": "a.py", "line": 2}],
        [
            {"kind": "source", "file": "a.py", "line": 1},
            {"kind": "step", "file": "a.py", "line": 2},
        ],
        ["source", "sink"],
        "steps",
    ],
)
def test_a_stored_flow_that_isnt_a_trace_from_the_request_doesnt_count(steps: Any) -> None:
    ev = {"category": "sql", "file": "app/db.py", "flows": [{"line": 2, "steps": steps}]}
    assert not rating.traced(ev) and not rating.reaches_control(ev)


# --- files that don't ship ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "file",
    [
        "tests/test_views.py",
        "app/views_test.py",
        "src/api.spec.ts",
        "spec/requests/users_spec.rb",
        "test/fixtures/app.py",
        "fixtures/server.js",
        "examples/flask_app.py",
        "demo/server.js",
        "app/views.example.py",
        "db/seeds.rb",
        "prisma/seed.ts",
        "database/seeders/UserSeeder.php",
        "src/seed_data.py",
        "node_modules/lib/index.js",
        "vendor/pkg/run.php",
        "dist/server.js",
        "docs/sample.py",
        "scripts/migrate.py",
        "e2e/server.ts",
    ],
)
def test_test_example_fixture_seed_vendored_and_helper_files_stay_medium(file: str) -> None:
    found = _one(_opengrep("sf-py-sql", file))
    assert found.severity == Severity.medium, file
    if not rating.seed_file(file):
        # The same judgement as the confidence: these are Weak, and a Weak finding never rises.
        assert assess(found.check_id, found.severity, found.evidence).level == WEAK


@pytest.mark.parametrize(
    "file",
    ["app/views.py", "src/routes/seedling.ts", "api/test_kitchen_orders.go", "lib/db.php"],
)
def test_app_code_with_look_alike_names_does_rise(file: str) -> None:
    found = _one(_opengrep("sf-py-sql", file))
    assert found.severity == Severity.critical, file
    assert assess(found.check_id, found.severity, found.evidence).level > WEAK


def test_a_traced_critical_is_never_the_one_left_off_a_capped_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cp, "CATEGORY_CAP", 2)
    hits = [Hit("bandit", "B608", f"app/a{i}.py", 1, "MEDIUM", "HIGH") for i in range(4)]
    hits.append(_opengrep("sf-py-sql", "app/z_last.py"))
    found, counts, capped = cp.to_findings(hits, REPO, SHA)
    assert found[0].evidence["file"] == "app/z_last.py" and found[0].severity == "critical"
    assert (counts["sql"]["found"], counts["sql"]["shown"]) == (5, 2)
    assert ("sql", "app/z_last.py") not in capped


# --- the whole scan: helper code inside the repo -----------------------------------------------


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    files = {
        "package.json": {"name": "shop"},
        "apps/web/package.json": {"name": "web", "dependencies": {"next": "15"}},
        "apps/web/scripts/release.js": "run()",
        "apps/web/src/server.js": "run()",
    }
    for rel, body in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(body if isinstance(body, str) else json.dumps(body), "utf-8")
    return root


def test_the_scan_settles_helper_code_back_to_medium_and_counts_the_rest(
    repo: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    hits = [
        _opengrep("sf-js-shell", "apps/web/scripts/release.js"),
        _opengrep("sf-js-shell", "apps/web/src/server.js"),
    ]
    monkeypatch.setattr(cp, "run_opengrep", lambda *a: RunOut(hits=list(hits)))
    monkeypatch.setattr(cp, "run_own", lambda *a: RunOut())
    monkeypatch.setattr(tools.shutil, "which", lambda name: None)
    out = cp.scan(repo, REPO, SHA, [], [], tmp_path)
    by_file = {f.evidence["file"]: f for f in out.findings}
    assert by_file["apps/web/src/server.js"].severity == Severity.critical
    helper = by_file["apps/web/scripts/release.js"]
    assert helper.severity == Severity.medium and helper.evidence["helper_folder"]
    assert out.stats[rating.STAT] == rating.RATING and out.stats["critical_paths"] == 1
    # Then one step lower for being helper code, as before the rule: info, not medium.
    rated = {f.evidence["file"]: f for f in code_scope.by_place(out.findings, [])}
    assert rated["apps/web/scripts/release.js"].severity == Severity.info
    assert rated["apps/web/src/server.js"].severity == Severity.critical


def test_a_helper_folder_at_the_root_stays_as_it_was() -> None:
    found = _one(_opengrep("sf-py-shell", "tools/deploy.py"))
    assert found.severity == Severity.medium
    (rated,) = code_scope.by_place([found], [])
    assert rated.severity == Severity.info  # one step lower, as before


def test_the_summary_says_nothing_about_severity() -> None:
    found = _one(_opengrep("sf-py-sql"))
    assert found.severity == "critical"
    words = f"{found.title} {found.summary}".lower()
    assert "medium" not in words and "critical" not in words
    got = assess(found.check_id, found.severity, found.evidence)
    assert "followed from the request" in got.reason


# --- the first scan after the rule ---------------------------------------------------------------


def test_the_first_scan_rated_by_path_is_known_from_the_previous_result() -> None:
    assert rating.first_rating(None) is False  # an app's first scan alerts for nothing anyway
    assert rating.first_rating({}) is True
    assert rating.first_rating({"patterns": {"files": {}}}) is True
    assert rating.first_rating({"patterns": "odd"}) is True
    assert rating.first_rating({"patterns": {rating.STAT: rating.RATING}}) is False
    # Rated by the first version of the rule (no one-line paths yet): its rises are quiet too.
    assert rating.RATING == 2
    assert rating.first_rating({"patterns": {rating.STAT: 1}}) is True


# --- a path of one line --------------------------------------------------------------------------


def _one_line(rule: str, file: str, line: int, tool: str = "opengrep") -> Hit:
    return Hit(tool, rule, file, line, flow=flow.one_line(file, line))


def test_the_request_read_inside_the_sql_call_is_critical() -> None:
    """Juice Shop's login: query(`... ${req.body.email} ...`); RailsGoat's
    User.where("id = '#{params[:user][:id]}'")."""
    assert _one(_one_line("sf-js-sql", "routes/login.ts", 34)).severity == Severity.critical
    rails = "app/controllers/users_controller.rb"
    assert _one(_one_line("sf-rb-sql", rails, 29)).severity == Severity.critical
    own_rule = _one(_one_line("own-py-template", "app/views.py", 7, "sfrules"))
    assert own_rule.severity == Severity.critical


def test_a_one_line_path_is_not_a_rise_anywhere_else() -> None:
    # Not into SQL, a shell, code run or a template: medium as before.
    assert _one(_one_line("sf-js-path", "routes/file.ts", 9)).severity == Severity.medium
    # Not shipped code: a test or example stays medium.
    assert _one(_one_line("sf-js-sql", "examples/login.ts", 3)).severity == Severity.medium
    # No flow at all: medium.
    assert _one(Hit("opengrep", "sf-js-sql", "routes/login.ts", 34)).severity == Severity.medium


def test_another_tool_on_the_line_takes_the_flow_opengrep_found() -> None:
    hits = [
        Hit("eslint", "sf/sql-concat", "routes/login.ts", 34),
        _one_line("sf-js-sql", "routes/login.ts", 34),
    ]
    found = _one(*hits)
    assert found.evidence["tools"] == ["eslint", "opengrep"]
    assert found.evidence["flows"] == [
        {"line": 34, **flow.one_line("routes/login.ts", 34).evidence()}
    ]
    assert found.severity == Severity.critical


def _finding(check_id: str, severity: Severity) -> FindingIn:
    return FindingIn(
        check_id=check_id,
        category=Category.code,
        severity=severity,
        title="t",
        location="me/shop/a.py",
        evidence={"file": "a.py"},
    )


def test_only_critical_pattern_findings_are_marked_quiet() -> None:
    found = [
        _finding("code.pattern.sql", Severity.critical),
        _finding("code.pattern.sql", Severity.medium),
        _finding("code.dependency", Severity.critical),
        _finding("code.secret.aws", Severity.critical),
    ]
    assert rating.mark_quiet(found) == 1
    assert [QUIET_RISE in f.evidence for f in found] == [True, False, False, False]
