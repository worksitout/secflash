"""The library call lists (worker/data/models): the pin in scripts/build_model_data.py, the README
beside the data and the data files agree; the script fetches model data files and nothing else;
its readers; and the loader worker/model_data.py.
Uses: scripts/build_model_data.py and model_data_readers.py (loaded by path), worker.model_data,
the rule table rules.py. Used by: pytest. Needs no database and no network.
"""

import hashlib
import importlib.util
import json
import sys
from collections import Counter
from pathlib import Path
from types import ModuleType

import pytest

from worker import model_data
from worker.jobs.code_patterns import rules

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "worker" / "data" / "models"


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "build_model_data", ROOT / "scripts" / "build_model_data.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


build = _script()
readers = sys.modules["model_data_readers"]  # the build script puts its own folder on the path


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# --- the pin ------------------------------------------------------------------------------------


def test_the_script_the_readme_and_the_data_name_the_same_pin() -> None:
    readme = (DATA / "README.md").read_text(encoding="utf-8")
    assert _sha(DATA / build.MANIFEST) == build.MANIFEST_SHA256
    for value in (build.CODEQL_COMMIT, build.PYSA_COMMIT, build.MANIFEST_SHA256):
        assert value in readme
    for lang in build.LANGUAGES:
        file = DATA / f"{lang}.json"
        document = json.loads(file.read_text(encoding="utf-8"))
        assert document["codeql"] == {"repo": build.CODEQL_REPO, "commit": build.CODEQL_COMMIT}
        assert document["pysa"] == {"repo": build.PYSA_REPO, "commit": build.PYSA_COMMIT}
        assert document["manifest_sha256"] == build.MANIFEST_SHA256
        assert document["columns"] == list(readers.COLUMNS)
        roles = Counter(row[0] for row in document["rows"])
        line = f"| `{lang}.json` | {roles['source']} | {roles['sink']} | `{_sha(file)}` |"
        assert line in readme, f"{lang}.json is not the file the README describes"
    assert sorted(p.stem for p in DATA.glob("*.json")) == sorted(build.LANGUAGES)


def test_every_row_points_at_a_file_in_the_list_of_sources() -> None:
    listed = {
        line.split("  ", 1)[1]: line.split("  ", 1)[0]
        for line in (DATA / build.MANIFEST).read_text(encoding="utf-8").splitlines()
    }
    for lang in build.LANGUAGES:
        for entry in model_data.entries(lang):
            assert f"{entry.origin}:{entry.file}" in listed
    # ... and the list holds nothing the script would refuse to fetch.
    for name in listed:
        origin, _, path = name.partition(":")
        assert build.allowed(origin, path), name
        assert not path.endswith((".ql", ".qll", ".qhelp"))


def test_both_licences_ship_beside_the_data_and_are_mit() -> None:
    listed = (DATA / build.MANIFEST).read_text(encoding="utf-8")
    for origin, holder in (("codeql", "GitHub, Inc."), ("pysa", "Meta Platforms, Inc.")):
        file = DATA / f"LICENSE-{origin}.txt"
        text = file.read_text(encoding="utf-8")
        assert text.startswith("MIT License")
        assert "Copyright (c) " in text and holder in text
        assert f"{_sha(file)}  {origin}:LICENSE" in listed
    notice = (ROOT / "NOTICE.md").read_text(encoding="utf-8")
    assert "worker/data/models" in notice and "GitHub, Inc." in notice
    assert "Meta Platforms, Inc." in notice


# --- what may be fetched ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "origin,path",
    [
        ("codeql", "java/ql/lib/ext/java.sql.model.json"),
        ("codeql", "python/ql/lib/semmle/python/frameworks/mcp.model.yml"),
        ("codeql", "LICENSE"),
        ("pysa", "stubs/taint/core_privacy_security/rce_sinks.pysa"),
        ("pysa", "stubs/taint/core_privacy_security/taint.config"),
        ("pysa", "stubs/third_party_taint/flask_sources_sinks.pysa"),
        ("pysa", "LICENSE"),
    ],
)
def test_model_data_files_may_be_fetched(origin: str, path: str) -> None:
    assert build.allowed(origin, path)


@pytest.mark.parametrize(
    "origin,path",
    [
        ("codeql", "java/ql/src/Security/CWE/CWE-089/SqlTainted.ql"),
        ("codeql", "java/ql/lib/semmle/code/java/security/QueryInjection.qll"),
        ("codeql", "java/ql/src/Security/CWE/CWE-089/SqlTainted.qhelp"),
        ("codeql", "java/ql/src/ext/x.model.json"),  # under a query folder
        ("codeql", "java/ql/lib/Security/x.model.json"),
        ("codeql", "java/ql/lib/queries/x.model.json"),
        ("codeql", "java/ql/test/x.model.json"),
        ("codeql", "java/ql/lib/ext/../../src/x.model.json"),
        ("codeql", "java/ql/lib/qlpack.yml"),
        ("codeql", "java/ql/lib/semmle/javascript/frameworks/mysql/model.json"),
        ("codeql", "cpp/ql/lib/ext/x.model.json"),  # not a language we build
        ("codeql", "README.md"),
        ("pysa", "source/interprocedural_analyses/taint/taint.ml"),
        ("pysa", "stubs/typeshed/typeshed/stdlib/os/__init__.pyi"),
        ("pysa", "stubs/taint/x.py"),
        ("other", "LICENSE.txt"),
    ],
)
def test_nothing_else_may_be_fetched(origin: str, path: str) -> None:
    assert not build.allowed(origin, path)
    if path != "LICENSE.txt":
        with pytest.raises(RuntimeError, match="refusing"):
            build.fetch(Path("unused"), origin, path)


# --- the readers (samples written here, not upstream text) --------------------------------------


def test_comments_are_stripped_but_not_inside_strings() -> None:
    text = '{"a": ["x // y", "z"], // gone\n "b": /* gone */ 1, "c": "\\"//"}'
    assert json.loads(readers.strip_comments(text)) == {"a": ["x // y", "z"], "b": 1, "c": '"//'}


def test_a_json_model_file_is_read_by_extensible() -> None:
    body = b"""{"extensions": [
      {"addsTo": {"pack": "p", "extensible": "sinkModel"},
       "data": [["db", "Conn", true, "Run", "", "", "Argument[0]", "sql-injection", "manual"],
                // a note
                ["db", "Conn", true, "Note", "", "", "Argument[0]", "log-injection", "manual"]]},
      {"addsTo": {"pack": "p", "extensible": "sourceModel"},
       "data": [["web", "Req", true, "Form", "", "", "ReturnValue", "remote", "manual"],
                ["web", "Req", true, "Env", "", "", "ReturnValue", "environment", "manual"]]},
      {"addsTo": {"pack": "p", "extensible": "summaryModel"}, "data": [["a", "b"]]},
      {"addsTo": {"pack": "p", "extensible": "packageGrouping"},
       "data": [["g", "example.com/one"], ["g", "example.com/two"]]}]}"""
    dropped: Counter[str] = Counter()
    rows, groups = readers.codeql_rows("go", readers.read_models("go/x.model.json", body), dropped)
    keys = ("role", "kind", "package", "type", "member", "at")
    assert [tuple(r[k] for k in keys) for r in rows] == [
        ("sink", "sql", "db", "Conn", "Run", "Argument[0]"),
        ("source", "remote", "web", "Req", "Form", "ReturnValue"),
    ]
    assert groups == {"g": ["example.com/one", "example.com/two"]}
    assert dropped == {"sink log-injection": 1, "source environment": 1}


def test_a_yaml_model_file_is_read() -> None:
    text = """extensions:
  - addsTo:
      pack: p
      extensible: sourceModel
    data:
      # a note
      - ['lib.Server', 'Member[handle].Parameter[0]', 'remote']
      - ["lib.Server!", "Member[it's]", 'remote']  # trailing
  - addsTo:
      pack: p
      extensible: sinkModel
    data: []
"""
    assert readers.read_yaml_models(text) == [
        ("sourceModel", ["lib.Server", "Member[handle].Parameter[0]", "remote"]),
        ("sourceModel", ["lib.Server!", "Member[it's]", "remote"]),
    ]
    rows, _ = readers.codeql_rows("python", readers.read_yaml_models(text), Counter())
    assert rows[0]["package"] == "lib" and rows[0]["member"] == "handle"
    assert rows[0]["at"] == "Parameter[0]"
    with pytest.raises(ValueError):
        readers.read_yaml_models("extensions:\n  - something: else\n")


@pytest.mark.parametrize(
    "path,member,at",
    [
        ("Member[a].Member[b].Argument[0]", "b", "Argument[0]"),
        ("Member[run,runSync].Argument[0,1]", "run,runSync", "Argument[0,1]"),
        ("ReturnValue.Member[send].Argument[0]", "send", "Argument[0]"),
        (
            "Member[use].Argument[0].Parameter[0].Member[url]",
            "use",
            "Argument[0].Parameter[0].Member[url]",
        ),  # noqa: E501
        ("Member[token]", "token", ""),
        ("Argument[0]", "", "Argument[0]"),
        ("Method[where].Argument[0]", "where", "Argument[0]"),
    ],
)
def test_an_access_path_gives_the_member_and_the_place(path: str, member: str, at: str) -> None:
    assert readers.split_path(path) == (member, at)


def test_library_names_of_javascript_types() -> None:
    assert readers._package_of("javascript", "mongoose.Model") == "mongoose"
    assert readers._package_of("javascript", "@scope/pkg.~Hidden") == "@scope/pkg"
    assert readers._package_of("javascript", "socket.io") == "socket.io"
    assert readers._package_of("ruby", "Mysql2::Client!") == "Mysql2"


def test_a_pysa_stub_is_read() -> None:
    text = """# a note
web.Request.form: TaintSource[UserControlled, UserControlled_Payload, Via[x]] = ...
web.Request.secret: TaintSource[ServerSecrets] = ...
web.Request.form: Sanitize = ...
@property
def web.Request.cookies(self) -> TaintSource[Cookies]: ...
if sys.version >= (3, 13, 0):
    def db.run(
        sql: TaintSink[SQL],  # the text
        *args,
        log: TaintSink[Logging] = ...,
        **kwargs: TaintSink[SQL, ViaValueOf[sql, WithTag["x"]]],
    ): ...
def os.start(cmd: TaintSink[ExecArgSink, ViaTypeOf[cmd]], env: TaintSink[ExecEnvSink]): ...
class web.Form(TaintSource[UserControlled]): ...
ModelQuery(
  name = "routes",
  find = "functions",
  where = Decorator(fully_qualified_callee.equals("web.route")),
  model = [Parameters(TaintSource[UserControlled])]
)
"""
    dropped: Counter[str] = Counter()
    rows = readers.pysa_rows(text, dropped)
    got = [(r["role"], r["kind"], r["upstream"], r["type"], r["member"], r["at"]) for r in rows]
    assert got == [
        ("source", "remote", "UserControlled", "web.Request", "form", "attribute"),
        ("source", "remote", "UserControlled_Payload", "web.Request", "form", "attribute"),
        ("source", "remote", "Cookies", "web.Request", "cookies", "return"),
        ("sink", "sql", "SQL", "db", "run", "sql"),
        ("sink", "sql", "SQL", "db", "run", "kwargs"),
        ("sink", "shell", "ExecArgSink", "os", "start", "cmd"),
        ("source", "remote", "UserControlled", "web", "Form", "class"),
    ]
    assert all(r["package"] in {"web", "db", "os"} and r["origin"] == "pysa" for r in rows)
    assert dropped == {"source ServerSecrets": 1, "sink Logging": 1, "sink ExecEnvSink": 1}


def test_a_data_file_is_the_same_bytes_whatever_order_the_rows_came_in() -> None:
    rows = [
        {"role": "sink", "kind": "sql", "upstream": "SQL", "package": "db", "type": "db",
         "member": "run", "at": "sql", "provenance": "manual", "origin": "pysa", "file": "b.pysa"},
        {"role": "source", "kind": "remote", "upstream": "remote", "package": "group:g",
         "type": "Req", "member": "Form", "at": "ReturnValue", "subtypes": True,
         "provenance": "manual", "origin": "codeql", "file": "a.model.json"},
    ]  # fmt: skip
    one = build.render("go", rows, {"g": ["two", "one"]}, "0" * 64)
    assert one == build.render("go", rows[::-1] + rows, {"g": ["one", "two"]}, "0" * 64)
    document = json.loads(one)
    assert document["files"] == ["a.model.json", "b.pysa"]
    assert document["groups"] == {"g": ["one", "two"]} and len(document["rows"]) == 2
    assert b"\r" not in one and one.endswith(b"\n")


# --- the loader ---------------------------------------------------------------------------------


def test_every_kind_in_the_data_files_under_a_category_we_have_a_code_for() -> None:
    assert set(model_data.KINDS.values()) <= set(rules.CATEGORIES)
    kept = {*readers.CODEQL_SINKS.values(), *readers.PYSA_SINKS.values()}
    assert kept == set(model_data.KINDS)
    assert {*readers.CODEQL_SOURCES.values(), *readers.PYSA_SOURCES.values()} == {
        model_data.SOURCE_KIND
    }
    for lang in build.LANGUAGES:
        for entry in model_data.entries(lang):
            if entry.role == "source":
                assert entry.kind == model_data.SOURCE_KIND
            else:
                assert entry.role == "sink" and entry.kind in model_data.KINDS
            assert entry.origin in {"codeql", "pysa"} and entry.package and entry.names


def test_sinks_and_sources_by_language() -> None:
    sql = model_data.sinks("python", "sql")
    assert sql and all(e.role == "sink" and e.kind == "sql" for e in sql)
    assert any(e.member == "execute" and e.package == "sqlite3" for e in sql)
    assert len(model_data.sinks("python")) > len(sql)
    assert sum(len(model_data.sinks("python", kind)) for kind in model_data.KINDS) == len(
        model_data.sinks("python")
    )
    request = "django.http.request.HttpRequest"
    django = [e for e in model_data.sources("python") if e.type == request]
    assert {"GET", "POST", "COOKIES", "body"} <= {e.member for e in django}
    assert any(
        e.package == "database/sql" and e.member == "Query" for e in model_data.sinks("go", "sql")
    )
    assert any(e.package == "net/http" for e in model_data.sources("go"))
    assert any(e.type == "HttpServletRequest" for e in model_data.sources("java"))
    assert model_data.sinks("csharp", "sql") and model_data.sinks("rust", "shell")
    assert model_data.sinks("ruby") == () and model_data.sources("ruby") == ()


def test_languages_that_share_a_list_and_ones_without_one() -> None:
    assert model_data.entries("typescript") == model_data.entries("javascript")
    assert model_data.entries("js") == model_data.entries("javascript")
    assert model_data.sinks("kotlin", "sql") == model_data.sinks("java", "sql")
    assert model_data.sinks("go", "sql") is model_data.sinks("go", "sql")  # read once
    for call in (
        lambda: model_data.sinks("php"),
        lambda: model_data.sources("swift"),
        lambda: model_data.sinks("python", "logging"),
    ):
        with pytest.raises(KeyError):
            call()


def test_a_group_of_packages_is_spelled_out() -> None:
    grouped = [e for e in model_data.sinks("go", "sql") if e.package == "group:gorm"]
    assert grouped
    assert set(model_data.packages("go", grouped[0])) >= {"gorm.io/gorm", "github.com/jinzhu/gorm"}
    plain = model_data.sinks("python", "sql")[0]
    assert model_data.packages("python", plain) == (plain.package,)
    for entry in model_data.entries("go"):
        assert model_data.packages("go", entry), entry.package


def test_names_of_an_entry() -> None:
    def entry(member: str, type_name: str) -> model_data.Entry:
        return model_data.Entry(
            "sink", "sql", "x", "p", type_name, member, "", "", "", False, "manual", "codeql", "f"
        )

    assert entry("find,findOne", "mongodb.Collection").names == ("find", "findOne")
    assert entry("__init__", "jinja2.Template").names == ("Template",)
    assert entry("", "Mysql2::Client!").names == ("Client",)
    assert entry("", "").names == ()


def test_one_switch_keeps_to_the_ext_folders(monkeypatch: pytest.MonkeyPatch) -> None:
    beside_a_library = "python/ql/lib/semmle/python/frameworks/mcp.model.yml"
    assert build.allowed("codeql", beside_a_library)
    monkeypatch.setattr(build, "CODEQL_OUTSIDE_EXT", False)
    assert not build.allowed("codeql", beside_a_library)
    assert build.allowed("codeql", "java/ql/lib/ext/java.sql.model.json")


def test_the_pin_the_loader_reports_is_the_scripts() -> None:
    assert model_data.pin() == {
        "codeql": build.CODEQL_COMMIT,
        "pysa": build.PYSA_COMMIT,
        "manifest_sha256": build.MANIFEST_SHA256,
    }
