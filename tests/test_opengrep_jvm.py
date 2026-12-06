"""Tests for Opengrep on Java and Kotlin servers: the rule table (the same categories as our own
Java line rules, so a place both report is one place), a line rule and a traced Opengrep hit on
one line making one finding that keeps the flow, Opengrep deciding those kinds in a file it read
(opengrep_wins), and the prefilter's language and words for .java and .kt files. The rules
against their samples run in test_opengrep_rules.py (real binary).
Uses: worker.jobs.code_patterns, worker.jobs.file_opengrep, tests/fixtures/code_patterns/opengrep.
Used by: pytest.
"""

from core.codes import resolve
from tests.test_opengrep_rules import REPO, SAMPLES, SHA
from worker.jobs import code_patterns as cp
from worker.jobs import file_opengrep
from worker.jobs.code_patterns import opengrep_wins, prefilter, tools
from worker.jobs.code_patterns.rules_own import OWN

JAVA = ("sql", "shell", "code", "deserialize", "ssrf", "path", "xss", "redirect", "ldap", "xpath")
KOTLIN = ("sql", "shell", "code", "deserialize", "ssrf", "path", "xss", "redirect")


def test_java_and_kotlin_rules_are_filed_like_the_line_rules() -> None:
    table = cp.TOOLS["opengrep"]
    assert {r for r in table if r.startswith("sf-java-")} == {f"sf-java-{f}" for f in JAVA}
    assert {r for r in table if r.startswith("sf-kt-")} == {f"sf-kt-{f}" for f in KOTLIN}
    for flow in ("sql", "shell", "deserialize", "ssrf", "path", "xss", "redirect"):
        line_rule = OWN[f"own-java-{flow}"]
        for lang in ("java", "kt"):
            assert table[f"sf-{lang}-{flow}"].category == line_rule.category, (lang, flow)
    assert table["sf-java-code"].category == table["sf-rb-code"].category == "exec"
    # LDAP and XPath have no code of their own: filed with the other patterns, with their fix.
    for flow in ("ldap", "xpath"):
        rule = table[f"sf-java-{flow}"]
        assert rule.category == "other" and rule.fix
    assert "java" in cp.TOOL_LANGS["opengrep"] and "java" in cp.TOOL_LANGS["sfrules"]


def test_java_line_rule_and_opengrep_on_one_line_are_one_place() -> None:
    """Java and Kotlin have two readers. Where our line rule and Opengrep report the same line,
    the file has one SQL issue with one place, Opengrep is named first, and the place keeps the
    path Opengrep followed (which also rates it as traced)."""
    path = tools.Flow(
        (
            ("source", "web/Api.java", 12),
            ("step", "data/Repo.java", 31),
            ("sink", "data/Repo.java", 40),
        )
    )
    hits = [
        tools.Hit("opengrep", "sf-java-sql", "data/Repo.java", 40, flow=path),
        tools.Hit("sfrules", "own-java-sql", "data/Repo.java", 40),
        tools.Hit("sfrules", "own-java-sql", "data/Repo.java", 58),
        tools.Hit("opengrep", "sf-kt-shell", "web/Tools.kt", 9, flow=path),
        tools.Hit("sfrules", "own-java-shell", "web/Tools.kt", 9),
    ]
    findings = {f.check_id: f for f in cp.to_findings(hits, REPO, SHA)[0]}
    assert set(findings) == {"code.pattern.sql", "code.pattern.shell"}
    sql = findings["code.pattern.sql"]
    assert resolve(sql.check_id).code == "SF-SEC-704"
    assert sql.evidence["lines"] == [40, 58] and sql.evidence["places"] == 2
    assert sql.evidence["tool"] == "opengrep" and sql.evidence["tools"] == ["opengrep", "sfrules"]
    assert [f["line"] for f in sql.evidence["flows"]] == [40]
    shell = findings["code.pattern.shell"]
    assert shell.evidence["lines"] == [9] and shell.evidence["places"] == 1
    assert [f["line"] for f in shell.evidence["flows"]] == [9]
    assert shell.severity == "critical"  # a traced path into a shell, in shipped code


def test_opengrep_decides_the_kinds_it_follows_in_a_file_it_read() -> None:
    """In a Java or Kotlin file Opengrep read, our line rules' hits of the kinds it follows are
    dropped (it traced the place, or saw the value checked); other kinds stay, and so does
    everything in a file it did not read or could not read."""
    handed = [
        "java/redirect_safe.java",  # request data and a redirect: read
        "java/sql_vulnerable_split_service.java",  # a call, no request in its language here
        "kotlin/sql_safe.kt",
        "python/sql_safe.py",  # not Java or Kotlin
    ]
    read = opengrep_wins.read_by_opengrep(SAMPLES, handed, {"kotlin/sql_safe.kt"})
    assert read == {"java/redirect_safe.java", "java/sql_vulnerable_split_service.java"}
    hits = [
        tools.Hit("sfrules", "own-java-redirect", "java/redirect_safe.java", 21),
        tools.Hit("sfrules", "own-java-csrf-off", "java/redirect_safe.java", 3),
        tools.Hit("sfrules", "own-java-sql", "kotlin/sql_safe.kt", 30),
        tools.Hit("opengrep", "sf-java-sql", "java/sql_vulnerable_split_service.java", 18),
        tools.Hit("sfrules", "own-java-sql", "java/sql_vulnerable_split_service.java", 18),
        tools.Hit("sfrules", "own-java-sql", "java/Other.java", 7),
    ]
    kept = opengrep_wins.traced_wins(hits, read)
    assert [(h.tool, h.rule, h.file) for h in kept] == [
        ("sfrules", "own-java-csrf-off", "java/redirect_safe.java"),
        ("sfrules", "own-java-sql", "kotlin/sql_safe.kt"),
        ("opengrep", "sf-java-sql", "java/sql_vulnerable_split_service.java"),
        ("sfrules", "own-java-sql", "java/Other.java"),
    ]
    # Every kind it drops is one an Opengrep rule of Java and of Kotlin follows.
    table = cp.TOOLS["opengrep"]
    for rule in opengrep_wins.DEFERS:
        kind = rule.removeprefix("own-java-")
        assert f"sf-java-{kind}" in table and f"sf-kt-{kind}" in table, rule
    assert opengrep_wins.read_by_opengrep(SAMPLES, ["python/sql_safe.py"], set()) == set()


def test_java_and_kotlin_files_get_their_own_rules() -> None:
    assert prefilter.language_of("src/main/java/shop/Api.java") == "java"
    assert prefilter.language_of("src/main/kotlin/shop/Api.kt") == "kotlin"
    assert {p.name.split("-")[0] for p in file_opengrep.rule_files("a/B.java")} == {"java"}
    assert {p.name.split("-")[0] for p in file_opengrep.rule_files("a/B.kt")} == {"kt"}


def test_the_prefilter_reads_spring_servlets_jaxrs_and_ktor() -> None:
    spring = (SAMPLES / "java/sql_vulnerable_spring.java").read_text(encoding="utf-8")
    assert prefilter.may_match(spring, "java")
    servlet = (SAMPLES / "java/sql_vulnerable_servlet.java").read_text(encoding="utf-8")
    assert prefilter.has_source(servlet, "java")
    ktor = (SAMPLES / "kotlin/sql_vulnerable_ktor.kt").read_text(encoding="utf-8")
    assert prefilter.may_match(ktor, "kotlin")
    # An Android screen reads no request: its file is not handed over for these rules.
    activity = (
        "package app\n\nclass MainActivity : AppCompatActivity() {\n"
        "    override fun onCreate(b: Bundle?) {\n"
        '        val a = intent.getStringExtra("a")\n'
        '        db.rawQuery("SELECT * FROM t WHERE a = \'" + a + "\'", null)\n'
        "    }\n}\n"
    )
    assert not prefilter.has_source(activity, "kotlin")
    # A Kotlin servlet reads its request through properties.
    assert prefilter.has_source("val q = request.queryString\n", "kotlin")
