"""Tests for the names on a data path: what a request source reads, picked out of the code a tool
gives for it (many languages' frameworks), the variable it lands in, a file-based router's route
and the route declared just above a handler, the shape a flow stores them in, our own rules'
flows, and hostile input (long text, quotes, unicode, newlines, values that must never be kept).

Uses: worker.jobs.code_patterns (flow, flow_names, own). Used by: pytest.
"""

import json
from typing import Any

import pytest

from worker.jobs.code_patterns import flow, own
from worker.jobs.code_patterns.flow_names import (
    MAX_NAMES,
    assigned,
    route_above,
    route_of_file,
    source_names,
    step_names,
)


@pytest.mark.parametrize(
    ("content", "names"),
    [
        # Python: Flask, Django, Tornado
        ('request.form["host"]', ("host",)),
        ('request.args.get("q")', ("q",)),
        ("request.GET.get('page')", ("page",)),
        ('request.get_json()["cmd"]', ("cmd",)),
        ('request.json["user"]["email"]', ("user", "email")),
        ('self.get_argument("name")', ("name",)),
        ("q: str = Query(None)", ("q",)),
        # JavaScript and TypeScript: Express, Koa, Next.js
        ("req.query.q", ("q",)),
        ('req.body["password"]', ("password",)),
        ("req.param('id')", ("id",)),
        ('searchParams.get("returnUrl")', ("returnUrl",)),
        ("formData.get('file')", ("file",)),
        ("ctx.request.body.name", ("name",)),
        ("{ q, page }", ("q", "page")),
        # Ruby: Rails, Sinatra
        ("params[:id]", ("id",)),
        ("params.require(:user).permit(:name)", ("user", "name")),
        ("cookies[:session]", ("session",)),
        # PHP: plain, Laravel, Symfony
        ("$_GET['page']", ("page",)),
        ("$_SERVER['HTTP_HOST']", ("HTTP_HOST",)),
        ("$request->input('email')", ("email",)),
        ("$request->query->get('q')", ("q",)),
        ("$request->email", ("email",)),
        ("request('token')", ("token",)),
        # C#: ASP.NET Core and classic ASP.NET
        ('Request.Query["returnUrl"]', ("returnUrl",)),
        ('Request["file"]', ("file",)),
        ("string returnUrl", ("returnUrl",)),
        ("[FromQuery] string search", ("search",)),
        ("returnUrl", ("returnUrl",)),
        # Java and Kotlin: servlets, Spring
        ('request.getParameter("file")', ("file",)),
        ("@RequestParam String q", ("q",)),
        # Rust: axum, actix-web
        ("Query(p): Query<Search>", ("Search",)),
        ("web::Json(form): web::Json<LoginForm>", ("LoginForm",)),
        ("Path(id): Path<u32>", ("id",)),
        # Elixir: Phoenix
        ('%{"id" => id, "q" => q}', ("id", "q")),
        ('conn.params["id"]', ("id",)),
    ],
)
def test_a_source_gives_the_key_or_field_it_reads(content: str, names: tuple[str, ...]) -> None:
    assert source_names(content) == names


@pytest.mark.parametrize(
    "content",
    [
        "request.form",  # a whole collection: nothing read by name
        "req.query",
        "params",
        "$_POST",
        "Request.Form",
        "request",
        "conn.params",
        "",
        None,
        42,
        ["request.form['x']"],
    ],
)
def test_a_bare_collection_or_no_text_gives_no_name(content: Any) -> None:
    assert source_names(content) == ()


@pytest.mark.parametrize(
    "content",
    [
        'request.args.get("q", "hunter2-secret")',  # the second argument is a value
        'request.form["a" + secret]',
        "request.form[key]",  # a variable: its value is not known, and never read
        'request.form["has space"]',
        'request.form["x-forwarded-for"]',
        'request.form["пароль"]',
        'request.form["' + "k" * 41 + '"]',
        "password = 'hunter2-secret'; cmd",
        '"ping -c 1 " + host',
        "os.system(cmd)",
    ],
)
def test_values_and_code_are_never_taken_for_names(content: str) -> None:
    got = source_names(content)
    assert got == (("q",) if content.startswith('request.args.get("q"') else ())


def test_hostile_input_is_cut_short_and_never_fails() -> None:
    long = "request.form" + ".x" * 10_000
    assert len(source_names(long)) <= MAX_NAMES
    assert source_names("x" * 100_000) == ()
    assert source_names('request.form[\n  "host"\n]') == ("host",)  # newlines inside the read
    assert source_names("request.form['host'\u0000]") == ()
    assert source_names("request.form['a']['b']['c']['d']['e']") == ("a", "b", "c")
    assert source_names("((((((((((") == () and source_names(']]]]\'""') == ()
    assert source_names("req.query." + "q" * 5000) == ()
    assert step_names("x" * 5000) == () and step_names("a\nb") == ()


@pytest.mark.parametrize(
    ("content", "names"),
    [
        ("host", ("host",)),
        ("$page", ("page",)),
        ("  returnUrl ", ("returnUrl",)),
        ("{ q, page: p, sort = 'asc' }", ("q", "page", "sort")),
        ("value", ()),  # says nothing about what was read
        ("req", ()),
        ("password = 'hunter2-secret'; cmd", ()),  # more than a variable: never read
        ("run(line)", ()),
        (None, ()),
    ],
)
def test_the_variable_the_data_lands_in(content: Any, names: tuple[str, ...]) -> None:
    assert step_names(content) == names


@pytest.mark.parametrize(
    ("line", "names"),
    [
        ('host = request.form["host"]', ("host",)),
        ("const { q, page } = req.query", ("q", "page")),
        ("$page = $_GET['page'];", ("page",)),
        ('String q = request.getParameter("q");', ("q",)),
        ("name: str = request.args['name']", ("name",)),
        ("if x == 1:", ()),
        ("x === y", ()),
        ("value = request.form", ()),
    ],
)
def test_the_variable_a_line_assigns_to(line: str, names: tuple[str, ...]) -> None:
    assert assigned(line) == names


@pytest.mark.parametrize(
    ("path", "route"),
    [
        ("app/api/upload/route.ts", "/api/upload"),
        ("src/app/(auth)/login/route.ts", "/login"),
        ("apps/web/app/api/users/[id]/route.js", "/api/users/[id]"),
        ("app/route.ts", "/"),
        ("pages/api/users/[id].ts", "/api/users/[id]"),
        ("src/pages/api/index.ts", "/api"),
        ("src/routes/api/items/+server.ts", "/api/items"),
        ("src/routes/login/+page.server.ts", "/login"),
        ("server/api/search.get.ts", "/api/search"),
        ("server/routes/hello.ts", "/hello"),
        ("app/views.py", ""),
        ("app/api/route.py", ""),
        ("src/pages/about.tsx", ""),
        ("app/api/" + "x" * 100 + "/route.ts", ""),
        ("app\\api\\upload\\route.ts", "/api/upload"),
    ],
)
def test_a_file_based_router_gives_the_route(path: str, route: str) -> None:
    assert route_of_file(path) == route


FLASK = """from flask import Flask, request
app = Flask(__name__)

@app.route('/ping', methods=['POST'])
def ping():
    host = request.form['host']
    return run(host)

def helper():
    other = request.args['x']
"""

EXPRESS = """const app = express()
app.post('/api/login', async (req, res) => {
  const user = req.body.user
  db.query(user)
})
function other(req) {
  const x = req.query.x
}
router.get('/mounted', (req, res) => {
  const y = req.query.y
})
"""

SPRING = """class SearchController {
  @GetMapping("/search")
  public String search(@RequestParam String q) {
    return jdbc.query(q);
  }
}
"""

SPRING_PREFIXED = """@RequestMapping("/api")
class SearchController {
  @GetMapping("/search")
  public String search(@RequestParam String q) {
    return jdbc.query(q);
  }
}
"""


def test_the_route_declared_just_above_a_handler() -> None:
    assert route_above(FLASK, 6, "python") == "/ping"
    assert route_above(FLASK, 10, "python") == ""  # a function with no route
    assert route_above(EXPRESS, 3, "js") == "/api/login"
    assert route_above(EXPRESS, 7, "js") == ""  # a new function started between
    assert route_above(EXPRESS, 10, "js") == ""  # a router's route depends on where it's mounted
    assert route_above(SPRING, 3, "java") == "/search"
    assert route_above(SPRING, 4, "java") == "/search"
    assert route_above(SPRING_PREFIXED, 4, "java") == ""  # the class-wide prefix isn't joined on
    assert route_above(FLASK, 99, "python") == "" and route_above(FLASK, 6, "ruby") == ""


def test_a_route_that_doesnt_look_like_one_is_dropped() -> None:
    text = "@app.route('/a b?c=1')\ndef x():\n    v = request.args['q']\n"
    assert route_above(text, 3, "python") == ""
    long = f"@app.route('/{'x' * 120}')\ndef x():\n    v = request.args['q']\n"
    assert route_above(long, 3, "python") == ""


# --- the shape a flow stores ---------------------------------------------------------------------


def _loc(line: int, path: str = "app/api/login/route.ts") -> dict[str, Any]:
    return {"path": path, "start": {"line": line, "col": 1}, "end": {"line": line, "col": 9}}


def _step(
    kind: str, line: int, content: Any, *children: dict[str, Any], path: str = ""
) -> dict[str, Any]:
    where = _loc(line, path) if path else _loc(line)
    return {"kind": kind, "location": where, "content": content, "children": [*children]}


def test_a_flow_stores_names_and_route_on_its_source_step_only() -> None:
    trace = [
        _step("source", 3, "req.body.password"),
        _step("through", 4, "pw"),
        _step("sink", 9, "db.query(sql)"),
    ]
    found = flow.read_flow(trace, str)
    assert found is not None and found.names == ("password",)
    assert found.route == "/api/login"  # app/api/login/route.ts
    stored = found.evidence()
    assert stored["steps"][0] == {
        "kind": "source",
        "file": "app/api/login/route.ts",
        "line": 3,
        "names": ["password"],
        "route": "/api/login",
    }
    assert all(set(s) == {"kind", "file", "line"} for s in stored["steps"][1:])
    assert "db.query" not in json.dumps(stored) and "req.body" not in json.dumps(stored)


def test_the_variable_after_the_source_is_the_name_when_the_source_reads_none() -> None:
    trace = [
        _step("source", 3, "request.form"),
        _step("through", 3, "host"),
        _step("sink_in_call", 4, "run_tool", _step("parameter", 7, "cmd"), _step("sink", 8, "x")),
    ]
    found = flow.read_flow(trace, str)
    assert found is not None and found.names == ("host",)


def test_a_call_after_the_source_is_skipped_and_its_parameter_names_the_data() -> None:
    trace = [
        _step("source", 3, "request.form"),
        _step("sink_in_call", 4, "run_tool", _step("parameter", 7, "cmd"), _step("sink", 8, "x")),
    ]
    found = flow.read_flow(trace, str)
    assert found is not None and found.names == ("cmd",)  # never "run_tool"


def test_no_names_and_no_route_store_nothing_extra() -> None:
    trace = [
        _step("source", 3, "request.form", path="a.py"),
        _step("through", 4, "value", path="a.py"),
        _step("sink", 9, "x", path="a.py"),
    ]
    found = flow.read_flow(trace, str)
    assert found is not None and found.names == () and found.route == ""
    assert all(set(s) == {"kind", "file", "line"} for s in found.evidence()["steps"])


def test_odd_content_never_breaks_a_flow() -> None:
    for content in (None, 7, {"a": 1}, ["x"], "x" * 50_000, "‮\u0000"):
        trace = [_step("source", 3, content), _step("through", 4, content), _step("sink", 9, "x")]
        found = flow.read_flow(trace, str)
        assert found is not None and len(found.steps) == 3 and found.names == ()


def test_the_1x_shape_reads_the_source_text_then_the_first_variable() -> None:
    trace = {
        "taint_source": ["CliLoc", [_loc(6, "a.py"), 'request.args["dir"]']],
        "intermediate_vars": [{"location": _loc(7, "a.py"), "content": "folder"}],
        "taint_sink": ["CliLoc", [_loc(9, "a.py"), "os.system(x)"]],
    }
    found = flow.read_flow(trace, str)
    assert found is not None and found.names == ("dir",)
    trace["taint_source"] = ["CliLoc", [_loc(6, "a.py"), "request.args"]]
    found = flow.read_flow(trace, str)
    assert found is not None and found.names == ("folder",)


# --- our own rules' flows ------------------------------------------------------------------------

PY_VIEW = """from flask import request
import subprocess

@app.route('/convert')
def convert():
    name = request.args.get("file")
    subprocess.run("convert " + name, shell=True)
"""


def test_own_rules_keep_the_names_of_their_origin_line() -> None:
    text = "def view(request):\n    q = request.GET['q']\n    return HttpResponse(q)\n"
    assert own.line_names(text.splitlines()[1], "python") == ("q",)
    assert own.line_names('    String f = request.getParameter("file");', "java") == ("file",)
    assert own.line_names("  public String s(@RequestParam String q) {", "java") == ("q",)
    assert own.line_names("    $page = $_GET['page'];", "php") == ("page",)
    assert own.line_names("  const { q } = req.query", "js") == ("q",)
    assert own.line_names("  folder = foo(1)", "python") == ("folder",)
    assert own.line_names("  folder = foo(1)", "csharp") == ("folder",)
    assert own.line_names("  x = foo(1)", "python") == ()  # says nothing


def test_an_own_rule_flow_carries_names_and_route() -> None:
    found = own.Found("own-py-x", 7, origin=6)
    lines = PY_VIEW.splitlines()
    named = own.named(found, PY_VIEW, lines, "python")
    assert named.names == ("file",) and named.route == "/convert"
    made = own.flow_of("app/views.py", named)
    assert made is not None and made.names == ("file",) and made.route == "/convert"
    assert made.evidence()["steps"][0]["names"] == ["file"]
    # A setting (no origin) has no flow and gets no names.
    assert own.named(own.Found("own-py-x", 7), PY_VIEW, lines, "python").names == ()
    assert own.flow_of("app/views.py", own.Found("own-py-x", 7)) is None
    # The request read inside the call itself: a flow of one line, with what that line reads.
    inline = 'run("convert " + request.args.get("file"), shell=True)\n'
    one = own.named(own.Found("own-py-x", 1, origin=1), inline, inline.splitlines(), "python")
    made = own.flow_of("app/views.py", one)
    assert made is not None and made.steps == (
        ("source", "app/views.py", 1),
        ("sink", "app/views.py", 1),
    )
    assert made.names == ("file",)
