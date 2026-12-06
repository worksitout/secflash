"""Tests for SecFlash's own line rules in the code pattern scan (worker.jobs.code_patterns.own):
each rule must catch its vulnerable sample on the marked lines and stay quiet on its careful one,
the rule table and the samples agree, every category has a code with our text, a followed value
keeps its flow, and the two false-alarm cuts hold (a third-party library copied into the repo,
SQL text in a database migration); the .env rule's placeholders, development files (lowered,
not hidden) and served files. Samples live in tests/fixtures/code_patterns/own; a line that
must be caught ends in `expect: <rule id>`. No tool has to be installed for these.

Uses: worker.jobs.code_patterns, core.codes, tests/fixtures/code_patterns/own. Used by: pytest.
"""

import json
import re
from pathlib import Path

import pytest

from core.codes import resolve
from core.confidence import assess, word
from worker.jobs import code_patterns as cp
from worker.jobs.code_patterns import own, tools
from worker.jobs.code_patterns.files import vendored
from worker.jobs.code_patterns.rules import CATEGORIES, OWN

SAMPLES = Path(__file__).parent / "fixtures" / "code_patterns" / "own"
EXPECT = re.compile(r"expect: ([\w-]+)")
FOLDERS = {
    "js": "js", "py": "python", "rb": "ruby", "php": "php", "java": "java", "cs": "csharp",
    "rs": "rust",
    "sh": "shell", "pl": "perl", "c": "c",  # tests/test_own_rules_c_shell_perl.py
    "dart": "dart", "scala": "scala", "lua": "lua",
    # tests/test_lang_sol_vb_fs_clj_apex.py
    "sol": "solidity", "vb": "vb", "fs": "fsharp", "apex": "apex",
    # tests/test_own_rules_swift_eex_groovy_ps.py; Phoenix templates sit under elixir/.
    "swift": "swift", "groovy": "groovy", "ps": "powershell", "ex": "elixir",
}  # fmt: skip
VIEW_ONLY = {"elixir"}  # a folder of views only: its language is not one the rules read
REPO, SHA = "me/shop", "abc123def4567890"
NEW_CATEGORIES = {
    "template": "SF-SEC-735",
    "xxe": "SF-SEC-736",
    "nosql": "SF-SEC-737",
    "jwt": "SF-SEC-738",
    "csrf": "SF-SEC-739",
    "massassign": "SF-SEC-740",
    "archive": "SF-SEC-741",
    "redirect": "SF-SEC-742",
    "random": "SF-SEC-760",
    "cookie": "SF-SEC-761",
    "cors": "SF-SEC-762",
    "debug": "SF-SEC-763",
    "listing": "SF-SEC-793",
    "upload": "SF-SEC-794",
    "reentrancy": "SF-SEC-770",
    "contract_access": "SF-SEC-771",
    "unchecked_call": "SF-SEC-772",
    "overflow": "SF-SEC-773",
    "sharing": "SF-SEC-774",
}


def _sample_files() -> list[str]:
    return sorted(p.relative_to(SAMPLES).as_posix() for p in SAMPLES.rglob("*") if p.is_file())


def _code_files() -> list[str]:
    return [f for f in _sample_files() if not f.startswith("config/")]


def _config_files() -> list[str]:
    return [f for f in _sample_files() if f.startswith("config/")]


def _expected() -> set[tuple[str, str, int]]:
    want: set[tuple[str, str, int]] = set()
    for rel in _sample_files():
        for n, line in enumerate((SAMPLES / rel).read_text(encoding="utf-8").splitlines(), 1):
            want |= {(m, rel, n) for m in EXPECT.findall(line)}
    return want


def _run() -> tools.RunOut:
    return tools.run_own(SAMPLES, _code_files(), _config_files())


# --- the samples ------------------------------------------------------------------------------


def test_each_rule_catches_its_samples_and_nothing_else() -> None:
    res = _run()
    assert not res.unread
    got = {(h.rule, h.file, h.line) for h in res.hits}
    want = _expected()
    assert got - want == set(), "flagged but not expected"
    assert want - got == set(), "expected but not flagged"


def test_every_rule_has_a_vulnerable_sample_and_every_class_a_careful_one() -> None:
    expected = _expected()
    assert {rule for rule, _, _ in expected} == set(OWN)
    assert not any("_safe" in rel for _, rel, _ in expected)
    for rule, rel, _ in expected:
        lang, kind = rule.split("-")[1:3]
        if rel.startswith("config/"):
            continue
        assert rel.startswith(FOLDERS[lang] + "/"), (rule, rel)
        assert "_vulnerable" in rel, (rule, rel)
    for lang in FOLDERS.values():
        classes = {p.name.split("_")[0] for p in (SAMPLES / lang).glob("*_vulnerable*")}
        for name in classes:
            assert list((SAMPLES / lang).glob(f"{name}_safe*")), (lang, name)


def test_each_framework_has_a_sample() -> None:
    names = " ".join(_sample_files())
    for name in ("express", "nest", "next", "flask", "django", "fastapi", "rails", "sinatra"):
        assert name in names
    assert "laravel" in names and "symfony" in names


def test_the_careful_samples_of_the_opengrep_rules_stay_quiet_too() -> None:
    """The other rule set's samples are a second opinion: what it calls careful code (escaped
    output, listed fields, checked redirects) must not be flagged by these rules either."""
    folder = SAMPLES.parent / "opengrep"
    files = sorted(
        p.relative_to(folder).as_posix()
        for p in folder.rglob("*")
        if p.is_file() and own.language_of(p.name)
    )
    res = tools.run_own(folder, files)
    assert len(files) > 80 and not res.unread
    # Not the Java and Kotlin ones: where Opengrep reads such a file its rules decide these kinds
    # and the line rules' hits there are dropped (code_patterns.opengrep_wins, test_opengrep_jvm).
    jvm = ("java/", "kotlin/")
    careful = {h.file for h in res.hits if "_safe" in h.file and not h.file.startswith(jvm)}
    assert sorted(careful) == []
    # And where both have a rule for the same thing, they agree on the lines.
    php = {h.line for h in res.hits if h.file == "php/xss_vulnerable.php"}
    assert php == {3, 4, 5, 6, 8, 10, 11}


def test_a_file_without_a_rules_words_is_not_read(monkeypatch: pytest.MonkeyPatch) -> None:
    made: list[str] = []
    real = own.Source

    def counting(rel: str, lang: str, text: str) -> own.Source:
        made.append(rel)
        return real(rel, lang, text)

    monkeypatch.setattr(own, "Source", counting)
    assert own.check_text("util.py", "def add(a, b):\n    return a + b\n") == []
    assert made == []
    assert own.check_text("notes.txt", "render_template_string(request.args['t'])") == []


def test_a_small_flask_file_that_only_sets_its_secret_is_read() -> None:
    """Nothing else in the file names a rule's words: `secret_key` alone must be enough."""
    text = 'from flask import Flask\n\napp = Flask(__name__)\napp.secret_key = "short-one"\n'
    assert [(f.rule, f.line) for f in own.check_text("app.py", text)] == [("own-py-cookie-key", 4)]
    # In a test or example file it is nobody's live secret.
    assert own.check_text("examples/app.py", text) == []


def test_python_values_are_followed_through_a_default_and_a_container() -> None:
    """`if not x: x = ""` leaves the request's value on the other path, and a dict entry is
    found again by its key; a check against a list, or another entry, ends the trail."""
    head = "from flask import redirect, request\n\n\ndef go():\n"
    followed = (
        '    to = request.args.get("to")\n    if not to:\n        to = ""\n'
        '    kept = {}\n    kept["to"] = to\n    return redirect(kept["to"])\n'
    )
    (hit,) = own.check_text("views.py", head + followed)
    assert (hit.rule, hit.line, hit.origin) == ("own-py-redirect", 10, 5)
    checked = (
        '    to = request.args.get("to")\n    if to not in PAGES:\n        to = "/"\n'
        "    return redirect(to)\n"
    )
    assert own.check_text("views.py", head + checked) == []
    other = (
        '    kept = {}\n    kept["to"] = request.args.get("to")\n    kept["home"] = "/"\n'
        '    return redirect(kept["home"])\n'
    )
    assert own.check_text("views.py", head + other) == []


# --- the table and the codes ------------------------------------------------------------------


def test_rules_file_under_categories_that_have_codes() -> None:
    assert set(cp.TOOLS["sfrules"]) == set(OWN)
    assert cp.TOOL_NAMES["sfrules"]
    assert set(cp.TOOL_LANGS["sfrules"]) == set(FOLDERS.values()) - VIEW_ONLY
    for category, code in NEW_CATEGORIES.items():
        assert category in CATEGORIES
        found = resolve(cp.PREFIX + category)
        assert found.code == code and found.preset is not None, category
        assert len(found.preset.steps) >= 2 and found.owasp, category
        # Plain words for someone who doesn't write code: a few sentences, then the fix.
        assert 2 <= len(re.findall(r"[.!?](?:\s|$)", found.preset.why)) <= 4, category
    used = {rule.category for rule in OWN.values()}
    # Java, Kotlin and C# have no other tool, so their rules also file under the older codes; a
    # guessable session cookie, XPath and LDAP queries have no code of their own yet and file
    # under "other"; code run from a string files under 705; a Rust cookie key written in the
    # code files under 709 with the other passwords and keys in code.
    older = {"xss", "crypto", "sql", "shell", "exec", "ssrf", "path", "tls", "other", "password"}
    assert used == {*NEW_CATEGORIES, *older}
    assert OWN["own-js-code"].category == "exec"
    assert {OWN[r].category for r in ("own-py-xpath", "own-py-ldap")} == {"other"}


def test_older_rules_moved_to_the_new_categories() -> None:
    """Redirects, mass assignment and archive unpacking had no code of their own: the rules that
    already found them (Opengrep, Bandit, gosec) now file under the same code as the new ones."""
    for lang in ("rb", "php", "ex"):
        assert cp.TOOLS["opengrep"][f"sf-{lang}-redirect"].category == "redirect"
    assert cp.TOOLS["opengrep"]["sf-rb-massassign"].category == "massassign"
    assert cp.TOOLS["gosec"]["G710"].category == "redirect"
    assert cp.TOOLS["gosec"]["G708"].category == "template"
    assert cp.TOOLS["bandit"]["B202"].category == "archive"
    assert cp.TOOLS["gosec"]["G305"].category == "archive"


def test_a_password_under_md5_raises_the_weak_hash_finding() -> None:
    """One finding per category per file: the password rule lifts Bandit's info to medium."""
    hits = [
        tools.Hit("bandit", "B324", "app/users.py", 9, "MEDIUM", "HIGH"),
        tools.Hit("sfrules", "own-py-pwhash", "app/users.py", 9),
    ]
    (finding,) = cp.to_findings(hits, REPO, SHA)[0]
    assert finding.check_id == "code.pattern.crypto" and finding.severity == "medium"
    assert finding.evidence["tools"] == ["bandit", "sfrules"] and finding.evidence["places"] == 1
    assert "password" in finding.summary
    (alone,) = cp.to_findings(hits[:1], REPO, SHA)[0]
    assert alone.severity == "info"


# --- findings, flows and confidence -----------------------------------------------------------


def test_findings_keep_lines_and_flows_but_no_source_text() -> None:
    res = _run()
    findings, _, _ = cp.to_findings(res.hits, REPO, SHA)
    by = {(f.check_id, f.evidence["file"]): f for f in findings}
    template = by[("code.pattern.template", "python/template_vulnerable.py")]
    assert template.title.startswith("Template built from input in python/template_vulnerable.py")
    assert template.evidence["tools"] == ["sfrules"] and template.evidence["places"] == 4
    assert "SecFlash's own rules (own-py-template)" in template.summary
    flow = template.evidence["flows"][0]
    assert [s["kind"] for s in flow["steps"]] == ["source", "sink"]
    assert flow["steps"][0]["line"] < flow["steps"][1]["line"] == flow["line"]
    assert resolve(template.check_id).code == "SF-SEC-735"
    stored = json.dumps([f.model_dump() for f in findings])
    for text in ("hunter2", "changeme", "topsecret", "dev-secret"):
        assert text not in stored  # the samples' secrets are never copied into a finding


def test_confidence_by_default() -> None:
    res = _run()
    findings, _, _ = cp.to_findings(res.hits, REPO, SHA)

    def level(check: str, file: str) -> str:
        f = next(f for f in findings if f.check_id == check and f.evidence["file"] == file)
        return word(assess(f.check_id, f.severity, f.evidence).level)

    # Followed from the request through a variable: strong. A switch, or input used on the
    # line it arrives on: plausible. A form that takes every field: weak.
    assert level("code.pattern.redirect", "python/redirect_vulnerable_flask.py") == "strong"
    assert level("code.pattern.csrf", "ruby/csrf_vulnerable.rb") == "plausible"
    assert level("code.pattern.xxe", "php/xxe_vulnerable.php") == "plausible"
    only_all = [h for h in res.hits if h.rule == "own-py-allfields"]
    (weak,) = cp.to_findings(only_all, REPO, SHA)[0]
    assert weak.severity == "info"
    got = assess(weak.check_id, weak.severity, weak.evidence)
    assert word(got.level) == "weak" and "every field" in got.reason


def test_what_is_not_proven_is_reported_lower_not_dropped() -> None:
    """A parameter in SQL text (the request is read in another file), a weak redirect check, a
    Rails app that never switches the forgery check on: plausible. A stored value a view marks
    as safe HTML: info and weak."""
    res = _run()
    findings, _, _ = cp.to_findings(res.hits, REPO, SHA)

    def of(check: str, file: str) -> tuple[str, str, list[str]]:
        f = next(f for f in findings if f.check_id == check and f.evidence["file"] == file)
        got = word(assess(f.check_id, f.severity, f.evidence).level)
        return f.severity, got, f.evidence["rules"]

    assert of("code.pattern.sql", "python/sql_vulnerable.py") == (
        "medium", "plausible", ["own-py-sql"],
    )  # fmt: skip
    assert resolve("code.pattern.sql").code == "SF-SEC-704"  # the code SQL text already had
    unset = "ruby/csrf_vulnerable_unset/app/controllers/application_controller.rb"
    assert of("code.pattern.csrf", unset)[:2] == ("medium", "plausible")
    assert of("code.pattern.jwt", "python/secret_vulnerable.py")[:2] == ("medium", "plausible")
    weak = [h for h in res.hits if h.rule == "own-js-redirect-weak"]
    assert len(weak) == 2 and all(h.flow is None for h in weak)
    stored = [h for h in res.hits if h.rule == "own-rb-xss-value"]
    stored += [h for h in res.hits if h.rule == "own-php-xss-value"]
    notes = cp.to_findings(stored, REPO, SHA)[0]
    assert {n.evidence["file"].rpartition(".")[2] for n in notes} == {"erb", "haml", "slim", "php"}
    for note in notes:
        assert note.severity == "info"
        assert word(assess(note.check_id, note.severity, note.evidence).level) == "weak"
    # Request data in the same view is the finding, and it lifts the file's issue to medium.
    assert of("code.pattern.xss", "ruby/xss_vulnerable_view.html.erb")[0] == "medium"


def test_sql_text_from_a_parameter_is_one_issue_with_bandits() -> None:
    """One finding per category per file: where Bandit sees the same line, it is one place."""
    hits = [
        tools.Hit("bandit", "B608", "models/member.py", 9, "MEDIUM", "MEDIUM"),
        tools.Hit("sfrules", "own-py-sql", "models/member.py", 9),
    ]
    (finding,) = cp.to_findings(hits, REPO, SHA)[0]
    assert finding.check_id == "code.pattern.sql" and finding.evidence["places"] == 1
    assert finding.evidence["tools"] == ["bandit", "sfrules"]


def test_a_followed_value_through_a_function_of_the_same_file_keeps_its_flow() -> None:
    """The template text is built in one function and the request is read in the one that
    calls it: the flow runs from the request line to the text."""
    res = _run()
    hit = next(
        h
        for h in res.hits
        if h.file == "python/template_vulnerable_text.py" and h.flow and h.line > 20
    )
    assert hit.flow is not None
    (source, sink) = hit.flow.steps
    assert source[2] > sink[2] == hit.line  # the request is read further down the file


def test_views_are_read_by_their_own_rules_only(tmp_path: Path) -> None:
    assert own.language_of("app/views/home/index.html.erb") == "erb"
    assert own.language_of("resources/views/home.blade.php") == "blade"
    assert own.language_of("templates/home.html.twig") == "twig"
    # A plain-text mail view is nobody's HTML, and a Blade file is not read as PHP.
    assert own.language_of("app/views/mailer/welcome.text.erb") is None
    assert own.check_text("resources/views/a.blade.php", "<?php echo $_GET['q']; ?>") == []
    views = {
        "app/views/a.html.erb": "<%= raw params[:q] %>\n",
        "resources/views/b.blade.php": "{!! request('q') !!}\n",
        "templates/c.html.twig": "{{ app.request.query.get('q')|raw }}\n",
        "app/views/d.html.haml": "= raw params[:q]\n",
        "app/views/e.html.slim": "p == params[:q]\n",
        "app/views/f.html.heex": "<%= raw(@q) %>\n",
    }
    for rel, text in views.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    res = cp.scan(tmp_path, REPO, SHA, [], [], tmp_path)
    assert own.language_of("app/views/d.html.haml") == "haml"
    assert own.language_of("app/views/e.html.slim") == "slim"
    # Phoenix templates have their own rules (own_eex.py) since 22 November.
    assert res.scanners["sfrules"] == "ran on 6 files: 6 found"
    assert {f.evidence["file"] for f in res.findings} == set(views)
    assert {f.check_id for f in res.findings} == {"code.pattern.xss"}


def test_java_and_kotlin_server_code_is_read(tmp_path: Path) -> None:
    """No other tool reads the two: they go to our own rules and are no longer named as not
    looked at."""
    code = {
        "src/main/java/shop/Find.java": (
            "class Find {\n  void run(HttpServletRequest request) throws Exception {\n"
            '    String q = request.getParameter("q");\n'
            '    statement.executeQuery("SELECT id FROM t WHERE name = \'" + q + "\'");\n'
            "  }\n}\n"
        ),
        "src/main/kotlin/shop/Repo.kt": (
            "class Repo {\n  fun find(name: String) =\n"
            "    jdbc.queryForList(\"SELECT id FROM t WHERE name = '$name'\")\n}\n"
        ),
    }
    for rel, text in code.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    res = cp.scan(tmp_path, REPO, SHA, [], [], tmp_path)
    assert res.scanners["sfrules"] == "ran on 2 files: 2 found"
    assert cp.NOT_CHECKED not in res.scanners
    assert {f.check_id for f in res.findings} == {"code.pattern.sql"}
    java = next(f for f in res.findings if f.evidence["file"].endswith("Find.java"))
    assert java.evidence["lines"] == [4] and java.evidence["rules"] == ["own-java-sql"]
    assert word(assess(java.check_id, java.severity, java.evidence).level) == "strong"


def test_csharp_server_code_and_razor_views_are_read(tmp_path: Path) -> None:
    """No other tool reads C#: it goes to our own rules, with Razor views, and is no longer
    named as not looked at. A switch has no flow, so it is plausible, not strong."""
    code = {
        "Shop/Startup.cs": (
            "public class Startup {\n  public void Configure(IApplicationBuilder app) {\n"
            "    app.UseDeveloperExceptionPage();\n  }\n}\n"
        ),
        "Shop/Data/Find.cs": (
            "public class Find {\n  public object Run(string name) {\n"
            "    return db.Users.FromSqlRaw($\"SELECT * FROM Users WHERE Name = '{name}'\");\n"
            "  }\n}\n"
        ),
        "Shop/Views/Home/Index.cshtml": '<p>@Html.Raw(Request.Query["q"])</p>\n',
        "Shop/Views/Home/About.cshtml": "<p>@Html.Raw(Model.Body)</p>\n",
    }
    for rel, text in code.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    res = cp.scan(tmp_path, REPO, SHA, [], [], tmp_path)
    assert res.scanners["sfrules"] == "ran on 4 files: 4 found"
    assert cp.NOT_CHECKED not in res.scanners
    by = {f.evidence["file"].rpartition("/")[2]: f for f in res.findings}
    assert by["Startup.cs"].check_id == "code.pattern.debug"
    assert resolve(by["Startup.cs"].check_id).code == "SF-SEC-763"
    assert by["Startup.cs"].title.startswith("Developer error page left on in Shop/Startup.cs:3")
    assert word(assess("code.pattern.debug", "medium", by["Startup.cs"].evidence).level) == (
        "plausible"
    )
    assert by["Find.cs"].check_id == "code.pattern.sql" and by["Find.cs"].evidence["lines"] == [3]
    assert by["Index.cshtml"].severity == "medium"
    about = by["About.cshtml"]
    assert about.severity == "info" and about.evidence["rules"] == ["own-cs-xss-value"]
    assert word(assess(about.check_id, about.severity, about.evidence).level) == "weak"


@pytest.mark.parametrize(
    "rel",
    [
        "Shop.Tests/ClientTests.cs",
        "tests/Shop.IntegrationTests/Api.cs",
        "ShopTests/Helpers.cs",
        "Shop/ClientTest.cs",
        "Shop/obj/Debug/net8.0/Shop.AssemblyInfo.cs",
        "Shop/bin/Release/Dump.cs",
        "Shop/Forms/Main.Designer.cs",
        "Shop/Generated/Routes.g.cs",
        "Shop/Migrations/ShopContextModelSnapshot.cs",
    ],
)
def test_csharp_tests_and_generated_code_are_left_alone(rel: str) -> None:
    text = (
        "class A {\n  void Run(IApplicationBuilder app, string name) {\n"
        "    app.UseDeveloperExceptionPage();\n"
        "    ServicePointManager.ServerCertificateValidationCallback = delegate { return true; };\n"
        '    db.Users.FromSqlRaw("SELECT * FROM Users WHERE Name = \'" + name + "\'");\n'
        "    var f = new BinaryFormatter(); f.Deserialize(body);\n  }\n}\n"
    )
    assert own.check_text(rel, text) == []
    # The same lines in the app's own code are four findings.
    assert len(own.check_text("Shop/Services/Contest.cs", text)) == 4
    assert own.check_text("Shop.Tests/Views/Index.cshtml", '@Html.Raw(Request.Query["q"])') == []


def test_csharp_strings_and_comments_are_not_code() -> None:
    """A verbatim string over several lines, a $ string's fixed part, a raw string and both
    kinds of comment hold no switch; what a $ string's hole runs is still code."""
    quiet = [
        'var a = @"app.UseDeveloperExceptionPage();\n  RequireSignedTokens = false ""x""";',
        'var b = $"ValidateLifetime = false {name}";',
        'var c = """\n  aes.Mode = CipherMode.ECB;\n  """;',
        "// app.UseDeveloperExceptionPage();",
        "/* DtdProcessing = DtdProcessing.Parse */",
        "/// <summary>new BinaryFormatter().Deserialize(x)</summary>",
    ]
    for line in quiet:
        text = f"class A {{ void M() {{\n{line}\n}} }}\n"
        assert own.check_text("Shop/Notes.cs", text) == [], line
    after = 'class A { void M() {\nvar a = @"one\ntwo";\napp.UseDeveloperExceptionPage();\n} }\n'
    assert [(f.rule, f.line) for f in own.check_text("Shop/Startup.cs", after)] == [
        ("own-cs-devpage", 4)
    ]


def test_rust_server_code_is_read(tmp_path: Path) -> None:
    """Rust goes to our own rules (and to Opengrep) and is no longer named as not looked at. A
    switch has no flow, so it is plausible, not strong."""
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "client.rs").write_text(
        "pub fn client() -> reqwest::Client {\n"
        "    reqwest::Client::builder()\n        .danger_accept_invalid_certs(true)\n"
        "        .build()\n        .unwrap()\n}\n",
        encoding="utf-8",
    )
    res = cp.scan(tmp_path, REPO, SHA, [], [], tmp_path)
    assert res.scanners["sfrules"] == "ran on 1 file: 1 found"
    assert cp.NOT_CHECKED not in res.scanners and res.stats["files"]["rust"] == 1
    (finding,) = res.findings
    assert finding.check_id == "code.pattern.tls" and resolve(finding.check_id).code == "SF-SEC-708"
    assert finding.evidence["lines"] == [3] and finding.evidence["rules"] == ["own-rs-tls-off"]
    assert word(assess(finding.check_id, finding.severity, finding.evidence).level) == "plausible"
    assert resolve("code.pattern.password").code == "SF-SEC-709"  # own-rs-cookie-key


@pytest.mark.parametrize(
    "rel",
    [
        "tests/client.rs",
        "crates/api/tests/login.rs",
        "benches/hash.rs",
        "examples/insecure_client.rs",
        "fuzz/fuzz_targets/parse.rs",
        "build.rs",
        "target/debug/build/out.rs",
        "vendor/somecrate/src/lib.rs",
        "src/client_test.rs",
        "src/tests.rs",
    ],
)
def test_rust_tests_examples_and_build_output_are_left_alone(rel: str) -> None:
    text = (
        "fn run(password: &str) {\n"
        "    let c = reqwest::Client::builder().danger_accept_invalid_certs(true).build();\n"
        "    let h = md5::compute(password);\n"
        "    let l = tower_http::cors::CorsLayer::very_permissive();\n}\n"
    )
    assert own.check_text(rel, text) == []
    # The same lines in the app's own code are three findings.
    assert len(own.check_text("src/client.rs", text)) == 3


def test_rust_strings_comments_and_test_code_are_not_code() -> None:
    """Raw and byte strings (over several lines too), both kinds of comment, and code only a
    test or a debug build compiles hold no switch; a lifetime is not the start of a character,
    so the line after one is still read."""
    quiet = [
        'let a = r#"\n  .danger_accept_invalid_certs(true)\n  "#;',
        'let b = b".danger_accept_invalid_certs(true)";',
        'let c = "CorsLayer::very_permissive()\n  over two lines";',
        "// let h = md5::compute(password);",
        "/* validation.validate_exp = false; */",
        "/// CorsLayer::very_permissive() is for local work only",
        "#[cfg(debug_assertions)]\nlet l = CorsLayer::very_permissive();",
        "if cfg!(debug_assertions) {\n  let l = CorsLayer::very_permissive();\n}",
    ]
    for line in quiet:
        text = f"fn m(password: &str) {{\n{line}\n}}\n"
        assert own.check_text("src/notes.rs", text) == [], line
    test_module = (
        "pub fn a() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {\n"
        "        let l = CorsLayer::very_permissive();\n    }\n}\n"
        '#[tokio::test(flavor = "multi_thread")]\nasync fn u() { Cors::permissive(); }\n'
    )
    assert own.check_text("src/lib.rs", test_module) == []
    after = (
        "fn pick<'a>(x: &'a str, y: &'a str) -> &'a str { x }\n"
        "fn m() { let c = 'x'; let l = CorsLayer::very_permissive(); }\n"
        "#[cfg(not(debug_assertions))]\nfn live() { let l = Cors::permissive(); }\n"
    )
    assert [(f.rule, f.line) for f in own.check_text("src/lib.rs", after)] == [
        ("own-rs-cors", 2),
        ("own-rs-cors", 4),
    ]


def test_php_request_data_that_is_only_tested_or_counted_is_not_output() -> None:
    """Cuts measured on a real plain-PHP project: a ternary's condition, arithmetic, a helper
    called through its namespace and a method of what a helper returned."""
    lines = [
        "echo ($_GET['sort'] ? \"<a href='?'>x</a>\" : '');",
        "echo '<p' . (!$_GET['q'] && $wide ? ' hidden' : '') . '>';",
        "$n = $_GET['page'] * 20; echo \"<b>$n</b>\";",
        "echo '<td>' . Html\\select('order', $names, $_POST['order']) . '</td>';",
        "echo '<td>' . theme()->input('q', $_GET['q']) . '</td>';",
    ]
    for line in lines:
        assert own.check_text("page.php", f"<?php\n{line}\n") == [], line
    # What comes out of the ternary still counts.
    hit = own.check_text("page.php", "<?php\necho ($wide ? $_GET['q'] : '<b>none</b>');\n")
    assert [f.rule for f in hit] == ["own-php-xss"]


def test_a_rails_app_without_the_forgery_check_needs_its_config_read() -> None:
    """The base controller alone proves nothing: with the config not among the files (a change
    review), or with the defaults loaded, nothing is reported."""
    base = "class ApplicationController < ActionController::Base\nend\n"
    # One file on its own only leaves a note for the second pass, which is no rule of the table.
    (note,) = own.check_text("app/controllers/application_controller.rb", base)
    assert cp.rule_of("sfrules", note.rule) is None
    folder = "ruby/csrf_vulnerable_unset/"
    alone = tools.run_own(SAMPLES, [folder + "app/controllers/application_controller.rb"])
    assert alone.hits == []
    both = tools.run_own(
        SAMPLES,
        [folder + "app/controllers/application_controller.rb", folder + "config/application.rb"],
    )
    assert [h.rule for h in both.hits] == ["own-rb-csrf-unset"]


# --- false alarms cut -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("rel", "head"),
    [
        ("public/js/jquery.validate.js", b"(function ($) { $.fn.validate = 1 })(jQuery)\n"),
        ("app/assets/javascripts/jquery-ui.js", b"var a = 1\n"),
        (
            "public/js/tabs.js",
            b"/**\n * Tabs widget\n * Copyright (c) 2014 Some Author\n"
            b" * Released under the MIT license\n */\n(function () {})()\n",
        ),
        ("static/lib/charts.js", b"// Charts v2 | (c) 2019 Someone | MIT License\nvar x\n"),
        ("src/widget.js", b"/*! Widget 3.1.4\n * (c) Somebody */\nel.innerHTML = x\n"),
    ],
)
def test_a_third_party_library_copied_into_the_repo_is_left_out(rel: str, head: bytes) -> None:
    assert vendored(head, rel)


@pytest.mark.parametrize(
    ("rel", "head"),
    [
        ("src/app.js", b"/* app 1.2.3 */\nel.innerHTML = x\n"),
        # The app's own file under public/, with an ordinary comment.
        ("public/js/app.js", b"// Opens the menu.\nfunction open() {}\n"),
        # A licence header outside a folder of static files: the project's own source.
        ("src/server.js", b"/**\n * Copyright (c) 2024 Us\n * MIT License\n */\nstart()\n"),
        ("src/jquery-helpers.ts", b"export const x = 1\n"),
    ],
)
def test_the_apps_own_files_are_still_read(rel: str, head: bytes) -> None:
    assert not vendored(head, rel)


def test_sql_text_in_a_migration_is_dropped_unless_request_data_reaches_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root = tmp_path / "repo"
    files = [
        "app/migrations/0004_backfill.py",
        "db/migrate/20240101000000_add_index.rb",
        "alembic/versions/1a2b_add_table.py",
        "app/reports.py",
    ]
    for rel in files:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text("x = 1\n", encoding="utf-8")
    flow = tools.Flow((("source", files[0], 2), ("sink", files[0], 4)))
    hits = [
        *(tools.Hit("bandit", "B608", rel, 3, "MEDIUM", "MEDIUM") for rel in files),
        tools.Hit("opengrep", "sf-py-sql", files[0], 4, flow=flow),
        tools.Hit("bandit", "B602", files[0], 5, "HIGH", "HIGH"),
    ]
    monkeypatch.setattr(tools.shutil, "which", lambda name: "/usr/bin/bandit")
    monkeypatch.setattr(cp, "run_bandit", lambda *a: tools.RunOut(hits=hits))
    monkeypatch.setattr(cp, "run_opengrep", lambda *a: tools.RunOut())
    res = cp.scan(root, REPO, SHA, [], [], tmp_path)
    sql = {f.evidence["file"]: f for f in res.findings if f.check_id == "code.pattern.sql"}
    # Kept: the app's own file, and the migration where request data was followed into the SQL.
    assert set(sql) == {"app/reports.py", files[0]}
    assert sql[files[0]].evidence["lines"] == [4] and sql[files[0]].evidence["flows"]
    assert res.stats["migration_sql"] == 3
    # Only SQL text is dropped there: another kind of finding in a migration stays.
    assert any(f.check_id == "code.pattern.shell" for f in res.findings)


# --- a committed .env ----------------------------------------------------------------------------


def _env(text: str, rel: str = ".env") -> list[tuple[str, int]]:
    from worker.jobs.code_patterns import own_settings

    return [(f.rule, f.line) for f in own_settings.dotenv(text, rel)]


def test_a_value_that_means_none_is_no_secret_in_a_dotenv() -> None:
    """A framework's sample .env (Laravel's) sets unused passwords to null: no secret. The key
    scan's own placeholder test decides (secret_triage.is_placeholder), one list for both."""
    text = "REDIS_PASSWORD=null\nMAIL_PASSWORD=null\nX_TOKEN=undefined\nY_SECRET='None'\n"
    text += "Z_PASSWORD=changeme\nW_PASSWORD=<set me>\nV_SECRET=${V}\nU_TOKEN=****\n"
    assert _env(text) == []
    # A short real value is the rule's whole point: kept (BrokenCrystals' JWT_SECRET_KEY=1234).
    assert _env("DATABASE_PASSWORD=bc\nJWT_SECRET_KEY=1234\nDATABASE_DEBUG=true\n") == [
        ("own-env-secret", 1),
        ("own-env-secret", 2),
    ]


def test_a_development_dotenv_is_lowered_not_hidden() -> None:
    weak = [("own-env-secret-dev", 2)]
    assert _env("APP_ENV=local\nDB_PASSWORD=root\n") == weak
    assert _env("NODE_ENV=test\r\nDB_PASSWORD=root\r\n") == weak
    assert _env("# defaults for development\nDB_PASSWORD=root\n") == weak
    assert _env("DEBUG=true\nDB_PASSWORD=root\nDB_HOST=localhost\n") == weak
    assert _env("APP_ENV=local\nDB_PASSWORD=root\n", "api/.env") == weak
    for name in (".env.local", ".env.example", ".env.sample", ".env.development", ".env.test"):
        assert _env("x=1\nDB_PASSWORD=root\n", "api/" + name) == weak, name
    # Not development: production, debug on with a real host, an env named like "local" in text.
    assert _env("APP_ENV=production\nDB_PASSWORD=root\n") == [("own-env-secret", 2)]
    assert _env("DEBUG=true\nDB_PASSWORD=root\nDB_HOST=db.shop.example\n")[0][0] == "own-env-secret"


def test_a_dotenv_in_the_served_files_keeps_its_full_rating() -> None:
    """client/public/.env is handed out by the web server: a real secret there is downloadable,
    so a development marker does not lower it. Its null values are still no secret."""
    text = "APP_ENV=local\nDB_PASSWORD=root\nREDIS_PASSWORD=null\nMAIL_PASSWORD=null\n"
    assert _env(text, "client/public/.env") == [("own-env-secret", 2)]
    assert _env("APP_ENV=local\nREDIS_PASSWORD=null\n", "client/public/.env") == []
