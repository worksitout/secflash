"""Tests for the paths SecFlash's own line rules follow across files (worker.jobs.code_patterns.
own_repo, own_cross): a controller's request data reaching a service's dangerous call keeps a
flow that starts in the controller, a PHP include brings the included file's request names
along, a session entry counts only when some file fills it from the request, an include's
pattern names few enough files, js-yaml's version is read from package.json, and without the
repo pass nothing crosses a file. The samples are in tests/fixtures/code_patterns/own.

Uses: worker.jobs.code_patterns (own, own_repo, tools). Used by: pytest.
"""

from pathlib import Path

from worker.jobs.code_patterns import own, own_repo, tools

SAMPLES = Path(__file__).parent / "fixtures" / "code_patterns" / "own"


def _files(*names: str) -> list[str]:
    return [n for n in names if (SAMPLES / n).is_file()]


def test_a_service_call_keeps_the_controller_as_the_start_of_its_flow() -> None:
    files = _files("js/service_vulnerable_controller.ts", "js/service_vulnerable_files.ts")
    res = tools.run_own(SAMPLES, files)
    by_rule = {h.rule: h for h in res.hits}
    path = by_rule["own-js-path"]
    assert path.file == "js/service_vulnerable_files.ts"
    steps = path.flow.steps
    assert steps[0] == ("source", "js/service_vulnerable_controller.ts", 16)
    assert steps[1] == ("step", "js/service_vulnerable_controller.ts", 17)
    assert steps[-1] == ("sink", "js/service_vulnerable_files.ts", path.line)
    # Two classes down: controller -> ReportFiles.open -> RemoteReports.fetch -> axios.
    ssrf = by_rule["own-js-ssrf"]
    assert [s[0] for s in ssrf.flow.steps] == ["source", "step", "step", "sink"]


def test_without_the_repo_pass_nothing_crosses_a_file() -> None:
    text = (SAMPLES / "js/service_vulnerable_controller.ts").read_text(encoding="utf-8")
    assert own.check_text("js/service_vulnerable_controller.ts", text) == []
    alone = tools.run_own(SAMPLES, ["js/service_vulnerable_files.ts"])
    assert alone.hits == []


def test_a_php_include_brings_the_request_names_of_the_file_it_includes() -> None:
    res = tools.run_own(SAMPLES, _files("php/include_vulnerable.php"))
    assert {h.line for h in res.hits if h.rule == "own-php-include"} == {13}
    pair = _files("php/include_vulnerable.php", "php/include_vulnerable_low.php")
    both = tools.run_own(SAMPLES, pair)
    hit = next(h for h in both.hits if h.line == 10)
    assert hit.flow is not None and hit.flow.steps[0][2] == 7  # the include line


def test_include_patterns_and_how_many_files_they_may_name() -> None:
    assert own_repo.include_pattern('ROOT . "vulnerabilities/fi/source/{$level}"') == (
        "*vulnerabilities/fi/source/*"
    )
    assert own_repo.include_pattern("'./config.php'") == "config.php"
    assert own_repo.include_pattern("$file") is None
    repo = own_repo.Repo(php_files=frozenset({"a/pages/x.php", "a/pages/y.php", "a/index.php"}))
    pages = ["a/pages/x.php", "a/pages/y.php"]
    assert repo.resolve("a/index.php", '__DIR__ . "/pages/{$p}"') == pages
    assert repo.resolve("a/index.php", "'pages/x.php'") == ["a/pages/x.php"]
    assert repo.resolve("a/index.php", '$dir . "/" . $name') == []  # says too little
    many = own_repo.Repo(php_files=frozenset(f"p/{i}.php" for i in range(20)))
    assert many.resolve("index.php", '"p/" . $x . ".php"') == []


def test_a_session_entry_counts_only_when_some_file_fills_it_from_the_request() -> None:
    sql = ["php/sql_vulnerable.php", "php/sql_safe.php"]
    with_form = tools.run_own(SAMPLES, [*sql, "php/sql_vulnerable_session.php"])
    lines = {(h.file, h.line) for h in with_form.hits if h.rule == "own-php-sql"}
    assert lines == {("php/sql_vulnerable.php", 7), ("php/sql_vulnerable.php", 11)}
    alone = tools.run_own(SAMPLES, sql)
    assert {(h.file, h.line) for h in alone.hits} == {("php/sql_vulnerable.php", 7)}


def test_js_yaml_below_4_is_read_from_package_json(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"dependencies": {"js-yaml": "~3.13.1"}}')
    assert own_repo.build(tmp_path, ["app.js"]).js_yaml_old
    (tmp_path / "package.json").write_text('{"dependencies": {"js-yaml": "^4.1.0"}}')
    assert not own_repo.build(tmp_path, ["app.js"]).js_yaml_old
    (tmp_path / "package.json").write_text("not json")
    assert not own_repo.build(tmp_path, ["app.js"]).js_yaml_old


def test_a_template_value_is_linked_to_the_view_that_renders_it() -> None:
    files = ["python/xss_vulnerable_view.py", "python/templates/xss_vulnerable_search.html"]
    res = tools.run_own(SAMPLES, files)
    hit = next(h for h in res.hits if h.line == 3)
    assert hit.rule == "own-py-xss" and hit.file == files[1]
    assert hit.flow is not None and hit.flow.steps[0][1] == files[0]
    # Without the view, only the request read right in the template is known.
    lone = tools.run_own(SAMPLES, files[1:])
    assert {h.line for h in lone.hits} == {6}


def test_a_service_fetch_to_a_fixed_host_is_not_ssrf(tmp_path: Path) -> None:
    """cal.com's Zoom service: the code from the callback goes into the query of a request to
    https://zoom.us/; the request can't pick the server. A host from the request stays."""
    (tmp_path / "zoom.controller.ts").write_text(
        'import { Controller, Get, Query } from "@nestjs/common";\n'
        'import { ZoomService } from "./zoom.service";\n\n'
        '@Controller("zoom")\n'
        "export class ZoomController {\n"
        "  constructor(private readonly zoom: ZoomService) {}\n\n"
        '  @Get("callback")\n'
        '  async callback(@Query("code") code: string, @Query("host") host: string) {\n'
        "    await this.zoom.connect(code);\n"
        "    await this.zoom.ping(host);\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "zoom.service.ts").write_text(
        "export class ZoomService {\n"
        "  async connect(code: string) {\n"
        "    return fetch(`https://zoom.us/oauth/token?grant=code&code=${code}`, {\n"
        '      method: "POST",\n'
        "    });\n"
        "  }\n\n"
        "  async ping(host: string) {\n"
        "    return fetch(`https://${host}/health`);\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    res = tools.run_own(tmp_path, ["zoom.controller.ts", "zoom.service.ts"])
    assert [(h.rule, h.file, h.line) for h in res.hits] == [("own-js-ssrf", "zoom.service.ts", 9)]
