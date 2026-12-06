"""Tests for the word check that decides which files Opengrep reads: its word lists must cover
every source and sink pattern in the rule files (so a new pattern can't be added without its
words), every vulnerable sample must pass it, a file it leaves out is not handed to Opengrep
and not reported as unread, and every run with a language's dangerous calls gets that
language's request files. The real-binary test in test_opengrep_rules.py runs through it too.
Uses: worker.jobs.code_patterns.{prefilter,opengrep_run}, infra/code-patterns/opengrep.
Used by: pytest.
"""

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.test_opengrep_rules import FOLDERS, SAMPLES, _fake_runs, _rule_files, _sample_files
from worker.jobs.code_patterns import opengrep_run, prefilter

POSITIVE = ("pattern", "pattern-inside")  # a match needs these; pattern-not ones take away


def _rules() -> list[dict[str, Any]]:
    return [
        rule
        for path in _rule_files()
        for rule in yaml.safe_load(path.read_text(encoding="utf-8"))["rules"]
    ]


def _lang(rule: dict[str, Any]) -> str:
    return FOLDERS[rule["id"].split("-")[1]]


def _leaves(node: dict[str, Any]) -> list[str]:
    """The pattern texts of one source or sink that a match must contain one of."""
    if "pattern" in node:
        return [node["pattern"]]
    if "pattern-either" in node:
        return [leaf for alt in node["pattern-either"] for leaf in _leaves(alt)]
    for part in node.get("patterns", []):
        if "pattern" in part or "pattern-either" in part or "patterns" in part:
            return _leaves(part)
    return []


def _covered(text: str, needs: list[prefilter.Need], lang: str = "") -> bool:
    """A need with names covers a pattern that has one of them; a need without names (a sink that
    is punctuation, like backticks) covers a pattern its shapes are found in."""
    found = prefilter.names(text, lang)
    return any(
        bool(found & set(need[0].split("|")))
        if need[0]
        else all(re.search(shape, text) for shape in need[1:])
        for need in needs
    )


def test_every_rule_has_its_sink_words() -> None:
    assert set(prefilter.SINKS) == {rule["id"] for rule in _rules()}


def test_every_sink_pattern_is_covered_by_a_word() -> None:
    """The fixed words of each sink pattern are in its rule's list: a sink added to a rule file
    without its word here fails, instead of quietly never being looked for."""
    for rule in _rules():
        leaves = [leaf for sink in rule["pattern-sinks"] for leaf in _leaves(sink)]
        assert leaves, rule["id"]
        for leaf in leaves:
            assert _covered(leaf, prefilter.SINKS[rule["id"]], _lang(rule)), (rule["id"], leaf)


def test_every_source_is_covered_by_a_word() -> None:
    """Each source names one of the listed words, in a pattern or in the regex on its name."""
    for rule in _rules():
        for source in rule["pattern-sources"]:
            text = yaml.safe_dump(source)
            lang = _lang(rule)
            assert _covered(text, prefilter.SOURCES[lang], lang), (rule["id"], text[:80])


def test_a_rule_is_only_ruled_out_by_what_all_its_sinks_refuse() -> None:
    """NEVER drops a rule for a file that starts with "use client": every sink of that rule
    must carry the matching pattern-not-inside, or a sink without it would be lost."""
    by_id = {rule["id"]: rule for rule in _rules()}
    assert set(prefilter.NEVER) == {"sf-js-ssrf"}
    for sink in by_id["sf-js-ssrf"]["pattern-sinks"]:
        refused = [p.get("pattern-not-inside", "") for p in sink["patterns"]]
        assert any(r.startswith('"use client";') for r in refused), sink
    code = "export const load = (params) => fetch(params.url)\n"
    assert prefilter.may_match(code, "js")  # on the server
    assert not prefilter.may_match('"use client";\n' + code, "js")
    assert not prefilter.may_match("// a note\n/* and\n another */\n'use client'\n" + code, "js")
    # Only at the top of the file, and only this rule: another rule still gets the file.
    assert prefilter.may_match('const a = 1;\n"use client";\n' + code, "js")
    assert prefilter.may_match('"use client";\n' + code + "db.query(params.q)\n", "js")


def test_every_vulnerable_sample_passes() -> None:
    for rel in _sample_files():
        if "_vulnerable" in rel and "_split_" not in rel:
            text = (SAMPLES / rel).read_text(encoding="utf-8")
            assert prefilter.may_match(text, prefilter.language_of(rel)), rel


def test_a_two_file_sample_hands_over_both_files() -> None:
    """A `_split_` sample is two files: `..._split_controller` reads the request and hands it
    on, `..._split_service` holds the dangerous call, where the finding is expected. Read
    together both are handed to Opengrep: with only the service among other files of its
    language, 2.0.0 found nothing across files (server run of 2026-11-19). C# has one per rule,
    every other language one."""
    services = [rel for rel in _sample_files() if "_split_service." in rel]
    assert {rel.split("/")[1].split("_")[0] for rel in services if rel.endswith(".cs")} == {
        rule.split("-")[2] for rule in prefilter.SINKS if rule.startswith("sf-cs-")
    }
    assert {rel.split("/")[0] for rel in services} == set(FOLDERS.values())
    for service in services:
        controller = service.replace("_split_service", "_split_controller")
        assert (SAMPLES / controller).is_file(), controller
        lang = prefilter.language_of(service)
        text = (SAMPLES / service).read_text(encoding="utf-8")
        assert prefilter.may_sink(text, lang) and not prefilter.has_source(text, lang), service
        asked = (SAMPLES / controller).read_text(encoding="utf-8")
        assert prefilter.has_source(asked, lang), service
        if lang == "csharp":
            assert not prefilter.may_sink(asked, lang), service
        assert prefilter.worth_reading(SAMPLES, [controller, service]) == [controller, service]
        assert prefilter.worth_reading(SAMPLES, [service]) == []  # no request file, no path
        assert ("expect:" in text) == ("_vulnerable" in service), service
        assert "expect:" not in asked and "across files:" not in text, service


def _picked(sources: dict[str, int], sinks: dict[str, int], unjudged: int = 0) -> prefilter.Picked:
    picked = prefilter.Picked(
        sources={lang: [f"{lang}/in{i}" for i in range(n)] for lang, n in sources.items()},
        sinks={lang: [f"{lang}/call{i}" for i in range(n)] for lang, n in sinks.items()},
        unjudged=[f"odd{i}" for i in range(unjudged)],
    )
    picked.cross = [
        *(f for files in picked.sources.values() for f in files),
        *(f for files in picked.sinks.values() for f in files),
        *picked.unjudged,
    ]
    return picked


def test_every_run_with_a_languages_calls_has_all_its_request_files() -> None:
    """The rule for cutting the files into runs: a run that gets dangerous calls of a language
    also gets every request file of that language; every file is in some run, and only request
    files are in more than one."""
    cases = [
        _picked({"python": 3}, {"python": 5}),  # small: one run
        _picked({"python": 3, "js": 2}, {"python": 5, "js": 4}, unjudged=2),  # packed together
        _picked({"csharp": 10}, {"csharp": 250}),  # 90 calls per run
        _picked({"js": 70}, {"js": 200}),  # more than half a run: 70 calls per run
        _picked({"php": 150}, {"php": 20}),  # more request files than a run holds
        _picked({"ruby": 4}, {}),  # every file with a call also takes the request
    ]
    for picked in cases:
        runs = prefilter.cross_runs(picked, 100)
        assert sorted({f for run in runs for f in run}) == sorted(picked.cross)
        for lang, calls in picked.sinks.items():
            for run in runs:
                if set(run) & set(calls):
                    assert set(picked.sources[lang]) <= set(run), lang
            # Each call is read once, and repeating the request files at most doubles the work.
            assert sum(f in calls for run in runs for f in run) == len(calls)
            src = picked.sources[lang]
            assert sum(f in src for run in runs for f in run) <= len(src) + len(calls)
        for run in runs:
            assert len(run) == len(set(run))
            assert len(run) <= 100 or len(run) <= 2 * max(map(len, picked.sources.values()))
    small, packed, cs, js, php, _ = (prefilter.cross_runs(p, 100) for p in cases)
    assert len(small) == 1 and len(packed) == 1
    assert [len(r) for r in cs] == [100, 100, 80]
    assert [len(r) for r in js] == [140, 140, 130]
    assert [len(r) for r in php] == [170]
    # Small units share a run; a unit is never cut.
    assert prefilter.cross_runs(_picked({"python": 1}, {"python": 1}, unjudged=3), 2) == [
        ["python/in0", "python/call0"],
        ["odd0", "odd1"],
        ["odd2"],
    ]


def _three_files(root: Path) -> list[str]:
    """views.py takes the request and has a call of its own; one.py and two.py only calls."""
    (root / "views.py").write_text(
        "import os\nfrom flask import request\n\ndef a():\n    os.system(request.args['c'])\n",
        encoding="utf-8",
    )
    for name in ("one.py", "two.py"):
        (root / name).write_text("import os\n\ndef run(c):\n    os.system(c)\n", encoding="utf-8")
    return ["views.py", "one.py", "two.py"]


def test_a_request_file_in_several_runs_gives_each_hit_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(opengrep_run, "OPENGREP_CHUNK", 2)
    hit = {"check_id": "sf-py-shell", "path": "views.py", "start": {"line": 5}}
    calls = _fake_runs(monkeypatch, {"results": [hit]}, {"results": [hit]})
    res = opengrep_run.run_opengrep(tmp_path, _three_files(tmp_path), tmp_path)
    assert res is not None and len(calls) == 2
    assert calls[0][-2:] == ["views.py", "one.py"] and calls[1][-2:] == ["views.py", "two.py"]
    assert [(h.file, h.line) for h in res.hits] == [("views.py", 5)] and res.parsed == 3


def test_after_giving_up_only_what_a_rule_could_fire_in_alone_is_read_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(opengrep_run, "OPENGREP_CHUNK", 2)
    files = _three_files(tmp_path)
    # The first run gives up: one.py and two.py can't be reported in alone, views.py can.
    calls = _fake_runs(monkeypatch, opengrep_run._OverMemory(), {})
    res = opengrep_run.run_opengrep(tmp_path, files, tmp_path)
    assert res is not None and len(calls) == 2
    assert "--enable-interfile" in calls[0] and calls[0][-2:] == ["views.py", "one.py"]
    assert "--enable-interfile" not in calls[1] and calls[1][-1] == "views.py"
    assert "one.py" not in calls[1] and "two.py" not in calls[1]
    assert res.narrowed == "memory cap" and res.unread == set()
    # The second gives up: views.py was a target of the finished first run, nothing is left.
    calls = _fake_runs(monkeypatch, {}, opengrep_run._OverMemory())
    res = opengrep_run.run_opengrep(tmp_path, files, tmp_path)
    assert res is not None and len(calls) == 2
    assert all("--enable-interfile" in call for call in calls)
    assert res.narrowed == "memory cap" and res.unread == set()


def test_a_file_gets_the_rules_of_its_language() -> None:
    assert set(prefilter.PREFIXES) == set(prefilter.SOURCES) == set(FOLDERS.values())
    assert {r.split("-")[1] for r in prefilter.SINKS} == set(prefilter.PREFIXES.values())
    for rel, lang in (
        ("app/models/user.rb", "ruby"),
        ("lib/tasks/import.rake", "ruby"),
        ("public/index.php", "php"),
        ("lib/shop_web/router.ex", "elixir"),
        ("mix.exs", "elixir"),
        ("app/db.py", "python"),
        ("src/api.ts", "js"),
        ("Shop/Controllers/HomeController.cs", "csharp"),
        ("src/routes/users.rs", "rust"),
        ("bin/server.dart", "dart"),
        ("app/controllers/Home.scala", "scala"),
        ("build.sc", "scala"),
        ("lua/app/views.lua", "lua"),
        ("Controllers/HomeController.vb", "vb"),
        ("src/shop/handlers.clj", "clojure"),
        ("force-app/main/default/classes/AccountController.cls", "apex"),
        ("Sources/App/routes.swift", "swift"),
        ("src/actions/users/show.cr", "crystal"),
        ("app/server.R", "r"),
        ("api/plumber.r", "r"),
        ("internal/handlers/users.go", "go"),
    ):
        assert prefilter.language_of(rel) == lang, rel


@pytest.mark.parametrize(
    ("lang", "text"),
    [
        ("js", "export async function GET(req) { return db.$queryRawUnsafe(req.query.q) }"),
        ("js", "const r = await request\n  .get(params.url)"),
        ("js", "app.get('/', (req, res) => res.status(200).send(req.query.name))"),
        (
            "js",
            "function P({ searchParams }) { return <p dangerouslySetInnerHTML={{ __html: x }} />",
        ),
        ("js", "handler = async (request: NextRequest) => fetch<Data>(request.nextUrl.href)"),
        ("js", "const { exec } = require('child_process'); exec(req.body.cmd)"),
        ("python", "def view(request, name):\n    return open(name).read()\n"),
        ("python", "@app.route('/x')\ndef x(name):\n    return name\n"),
        ("python", "import subprocess as sp\nsp.run(request.args['c'], shell=True)\n"),
        # Tornado never names the request: a handler reads it through its own methods.
        ("python", "class H(Handler):\n def get(self):\n  db.execute(self.get_argument('q'))\n"),
        ("ruby", 'def show\n  @u = User.where("id = #{params[:id]}")\nend\n'),
        ("ruby", "def run\n  `ls #{params[:dir]}`\nend\n"),  # a sink with no name
        ("php", "<?php mysqli_query($conn, 'SELECT ' . $_GET['col']);"),
        ("php", "<p><?= $_GET['name'] ?></p>"),  # the short echo tag
        ("php", "<?php function show(Request $request) { return redirect($request->next); }"),
        ("elixir", 'def show(conn, %{"id" => id}) do\n  Repo.query("SELECT #{id}")\nend\n'),
        (
            "csharp",
            "class ItemsController : Controller {\n  public IActionResult Find(string name) =>\n"
            '    Ok(_db.Items.FromSqlRaw("SELECT * FROM items WHERE name = \'" + name + "\'"));\n}',
        ),
        ("csharp", 'var id = Request["id"]; cmd.CommandText = "SELECT * FROM t WHERE id = " + id;'),
        ("csharp", 'app.MapGet("/x", (string q, SqlConnection conn) => conn.Query<Item>(q));'),
        ("rust", "async fn h(Query(p): Query<S>) -> String { reqwest::get(&p.url).await }"),
        ("rust", '#[get("/x?<q>")]\nfn x(q: &str) { Command::new(q).spawn(); }'),
        ("rust", "async fn t(req: HttpRequest) { conn.execute(req.query_string(), []); }"),
        ("dart", "f(Request request) => db.rawQuery(request.url.queryParameters['q']);"),
        ("dart", "Response f(Request req, String id) => Response.found(id);"),
        ("dart", "g(GoRouterState s) => localDb.query('t', where: s.pathParameters['w']);"),
        ("scala", 'def a = Action { request => SQL(s"x ${request.getQueryString("q")}") }'),
        ("scala", "def b(next: String) = Action { Redirect(next) }"),
        ("scala", 'parameter("q") { q => complete(sql"SELECT #$q".as[String]) }'),
        ("lua", "local a = ngx.req.get_uri_args()\nos.execute('ping ' .. a.host)\n"),
        ("lua", "db:query('SELECT ' .. ngx.var.arg_col)"),
        (
            "lua",
            "function H:access() kong.response.exit(kong.request.get_header('x')) end\n"
            "httpc:request_uri(kong.request.get_query_arg('u'))",
        ),
        ("swift", 'import Vapor\nlet q = req.query["q"] ?? ""\nreturn req.redirect(to: q)'),
        ("swift", 'import Vapor\nlet n = req.parameters.get("n")!\nsystem("ping " + n)'),
        ("crystal", 'get "/" do |env|\n  system("ping #{env.params.query["h"]}")\nend'),
        ("crystal", 'get "/" do |env|\n  q = env.params.query["q"]\n  "<b>#{q}</b>"\nend'),
        ("r", "server <- function(input, output) {\n  system(paste('ping', input$host))\n}"),
        ("r", "#* @get /u\nfunction(name) {\n  dbGetQuery(con, paste0('SELECT ', name))\n}"),
        (
            "go",
            "func h(w http.ResponseWriter, r *http.Request) {\n"
            'db.Query("SELECT " + r.FormValue("q"))\n}',
        ),
        ("go", 'func h(c *gin.Context) {\n  c.Redirect(302, c.Query("next"))\n}'),
        ("go", 'func h(c echo.Context) error {\n  return c.HTML(200, c.Param("x"))\n}'),
        ("go", 'import beego\nfunc (c *Ctl) Get() { exec.Command(c.GetString("t")) }'),
        (
            "swift",
            'import Hummingbird\nlet s = request.uri.queryParameters["s"]\n'
            'try db.execute(sql: "x" + s)',
        ),
        ("vb", 'Dim c As New SqlCommand("SELECT " & Request.QueryString("q"), conn)'),
        ("vb", "Function F(q As String) As ActionResult\nReturn Redirect(q)\nEnd Function"),
        ("clojure", '(defn h [req] (jdbc/query db [(str "SELECT " (:q (:params req)))]))'),
        (
            "apex",
            "String q = ApexPages.currentPage().getParameters().get('q');\nDatabase.query(q);",
        ),  # noqa: E501
    ],
)
def test_files_a_rule_could_fire_in_are_kept(lang: str, text: str) -> None:
    assert prefilter.may_match(text, lang)


@pytest.mark.parametrize(
    ("lang", "text"),
    [
        ("js", "export const add = (a: number, b: number) => a + b"),  # no request, no call
        ("js", "fetch('/api/items').then((r) => r.json())"),  # a risky call, no request data
        ("js", "export function GET(request) { return request.headers.get('x') }"),  # no sink
        ("js", "const requestCount = 1; const query = 'a'; prefetch(query)"),  # parts of words
        ("python", "def total(items):\n    return sum(items)\n"),
        ("python", "import os\nprint(os.getcwd())\n"),  # a sink word, no request data
        ("ruby", "class User < ApplicationRecord\n  has_many :orders\nend\n"),
        ("ruby", "def total\n  Order.where(paid: true).sum(:amount)\nend\n"),  # no request data
        ("php", "<?php function total(array $rows) { return array_sum($rows); }"),
        ("php", "<?php echo date('Y');"),  # a sink word, no request data
        ("elixir", "defmodule Shop.Math do\n  def add(a, b), do: a + b\nend\n"),
        ("elixir", "def index(conn, _params) do\n  render(conn, :index)\nend\n"),  # no sink
        ("csharp", "public class Totals { public int Add(int a, int b) => a + b; }"),
        # A sink word, no request data; and a request with a Query that is not Dapper's.
        ("csharp", 'var cmd = new SqlCommand("SELECT 1", conn); var request = BuildRequest();'),
        ("csharp", 'class PingController : Controller { string Q() => Request.Query["q"]; }'),
        ("rust", "pub fn add(a: i64, b: i64) -> i64 { a + b }"),
        # A file call with no request data (a std Path is not axum's), and a request, no call.
        ("rust", 'fn read(base: &Path) -> String { fs::read_to_string(base.join("a")).unwrap() }'),
        ("rust", "pub async fn echo(Query(p): Query<S>) -> Json<S> { Json(p) }"),
        ("dart", "int add(int a, int b) => a + b;"),
        ("dart", "Future<void> save(Note n) => db.rawInsert('INSERT INTO n VALUES (?)', [n.t]);"),
        ("dart", "Response hello(Request request) => Response.ok('hi');"),
        ("scala", "object Totals { def add(a: Int, b: Int): Int = a + b }"),
        ("scala", 'def all() = DB.withConnection { implicit c => SQL"SELECT * FROM t".as(p.*) }'),
        ("lua", "local function add(a, b) return a + b end"),
        ("vb", "Function Add(a As Integer, b As Integer) As Integer\nReturn a + b\nEnd Function"),
        ("vb", 'Process.Start("backup.exe")'),  # a call, no request data
        ("clojure", "(defn add [a b] (+ a b))"),
        ("clojure", '(shell/sh "git" "pull")'),  # a call, no request data
        ("apex", "public class Totals { public static Integer add(Integer a) { return a; } }"),
        ("apex", r"\documentclass{article}\ProvidesClass{thesis}"),  # a LaTeX class file
        ("lua", "os.execute('logrotate /etc/logrotate.conf')"),  # a call, no request data
        ("lua", "local player = self.health + 1"),  # a game script's self, no request
        ("swift", "func add(_ a: Int, _ b: Int) -> Int { a + b }"),
        ("crystal", "def add(a : Int32, b : Int32)\n  a + b\nend"),
        ("crystal", 'system("uptime")'),  # a call, no request data
        ("r", "add <- function(a, b) a + b"),
        ("r", "system('uptime')\nx <- input_data$value"),  # no request, a name like input
        ("go", "func Add(a, b int) int { return a + b }"),
        # context.Context is not a request.
        ("go", 'func run(ctx context.Context) { db.QueryContext(ctx, "SELECT 1") }'),
        ("go", 'func main() { exec.Command("git", "pull").Run() }'),  # no request data
        # GetString in a file that does not name beego: a settings reader, not a controller.
        ("go", 'func (c *Config) Load() { os.ReadFile(c.GetString("path")) }'),
        ("swift", 'let task = Process()\ntask.arguments = ["-c", "uptime"]'),  # no request
        ("swift", 'import Vapor\napp.get("hi") { req in "hi" }'),  # a request, no sink
        # An iOS app's URLRequest is not a request to the app.
        ("swift", "import UIKit\nlet u = request.url!\ntask = session.dataTask(with: u)"),
    ],
)
def test_files_no_rule_can_fire_in_are_left_out(lang: str, text: str) -> None:
    assert not prefilter.may_match(text, lang)


def test_a_file_it_cannot_judge_is_handed_over(tmp_path: Path) -> None:
    (tmp_path / "plain.ts").write_text("export const a = 1\n", encoding="utf-8")
    (tmp_path / "wide.ts").write_bytes("fetch(req.query.u)".encode("utf-16-le"))
    (tmp_path / "latin.py").write_bytes(b"# caf\xe9\nx = 1\n")
    files = ["plain.ts", "wide.ts", "latin.py", "gone.js"]
    assert prefilter.worth_reading(tmp_path, files) == ["wide.ts", "latin.py", "gone.js"]


def test_opengrep_gets_only_the_files_a_rule_could_fire_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "util.ts").write_text("export const add = (a, b) => a + b\n", encoding="utf-8")
    (tmp_path / "route.ts").write_text(
        "export const GET = (req) => fetch(req.query.u)\n", encoding="utf-8"
    )
    calls = _fake_runs(monkeypatch, {})
    res = opengrep_run.run_opengrep(tmp_path, ["route.ts", "util.ts"], tmp_path)
    assert res is not None and len(calls) == 1
    assert calls[0][-1] == "route.ts" and "util.ts" not in calls[0]
    # Left out because nothing can match there: read, not "couldn't check".
    assert res.unread == set() and res.parsed == 1


def test_a_dangerous_call_is_read_when_another_file_takes_the_request(tmp_path: Path) -> None:
    # Opengrep 2 follows data across files and reports at the dangerous call.
    (tmp_path / "views.py").write_text(
        "from flask import request\n\ndef show():\n    return run(request.args['c'])\n",
        encoding="utf-8",
    )
    (tmp_path / "shell.py").write_text(
        "import os\n\ndef run(cmd):\n    return os.system(cmd)\n", encoding="utf-8"
    )
    (tmp_path / "sums.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (tmp_path / "exec.ts").write_text(
        "import { exec } from 'child_process'\nexport const run = (c) => exec(c)\n",
        encoding="utf-8",
    )
    files = ["views.py", "shell.py", "sums.py", "exec.ts"]
    # shell.py has the call and views.py the request: both go, so the path between them is in
    # the run. No JS/TS file takes a request, so exec.ts does not.
    assert prefilter.worth_reading(tmp_path, files) == ["views.py", "shell.py"]
    assert prefilter.worth_reading(tmp_path, files, cross_file=False) == []
    assert prefilter.worth_reading(tmp_path, ["shell.py", "sums.py"]) == []


def test_nothing_to_read_means_no_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "util.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    calls = _fake_runs(monkeypatch)
    res = opengrep_run.run_opengrep(tmp_path, ["util.py"], tmp_path)
    assert res is not None and not calls
    assert res.unread == set() and res.parsed == 0 and not res.stopped
