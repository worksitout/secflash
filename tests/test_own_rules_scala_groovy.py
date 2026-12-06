"""Tests for the Scala, Groovy, Twirl and GSP rules of the 2026-11-22 accuracy round: views are
collected and read by their own rules, a GSP model entry is followed from its controller, the
Grails version decides whether a GString in HQL is pasted, and the JVM parser rules read the
build file beside the code. The samples themselves are checked by test_own_rules.py.
Uses: worker.jobs.code_patterns, tests/fixtures/code_patterns/own. Used by: pytest.
"""

from pathlib import Path

from worker.jobs.code_patterns import own, tools
from worker.jobs.code_patterns.own_repo import Repo

SAMPLES = Path(__file__).parent / "fixtures" / "code_patterns" / "own"


def test_twirl_and_gsp_views_are_collected_and_read_by_their_rules(tmp_path: Path) -> None:
    for rel in ("app/views/home.scala.html", "grails-app/views/task/list.gsp"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("x\n", encoding="utf-8")
    got = tools.collect(tmp_path, [], [])
    assert sorted(got.views) == ["app/views/home.scala.html", "grails-app/views/task/list.gsp"]
    assert own.language_of("app/views/home.scala.html") == "twirl"
    assert own.language_of("grails-app/views/task/list.gsp") == "gsp"


def test_a_gsp_model_entry_starts_in_its_controller() -> None:
    app = "groovy/gsp_vulnerable_app"
    view = f"{app}/grails-app/views/task/list.gsp"
    res = tools.run_own(SAMPLES, [view])
    flows = [h.flow for h in res.hits if h.rule == "own-groovy-gsp-xss" and h.line == 6]
    assert flows and flows[0] is not None
    assert flows[0].steps[0][1] == f"{app}/grails-app/controllers/shop/TaskController.groovy"


def test_the_grails_version_decides_whether_a_gstring_is_pasted_into_hql(tmp_path: Path) -> None:
    code = "class A { def s() { Order.find(\"from Order where note = '${params.q}'\") } }\n"
    rel = "grails-app/controllers/shop/A.groovy"
    (tmp_path / rel).parent.mkdir(parents=True)
    (tmp_path / rel).write_text(code, encoding="utf-8")

    def rules() -> set[str]:
        return {f.rule for f in own.check_text(rel, code, None, Repo(root=tmp_path))}

    assert rules() == set()  # no version known: GORM 6+ is assumed, which binds it
    (tmp_path / "application.properties").write_text("app.grails.version=2.4.4\n")
    assert rules() == {"own-groovy-hql-gstring"}
    (tmp_path / "application.properties").unlink()
    (tmp_path / "gradle.properties").write_text("grailsVersion=5.3.2\n")
    assert rules() == set()


def test_scala_xml_is_read_by_the_version_its_build_pins(tmp_path: Path) -> None:
    code = "object F { def t(b: String) = scala.xml.XML.loadString(b) }\n"
    (tmp_path / "F.scala").write_text(code, encoding="utf-8")

    def rules() -> set[str]:
        return {f.rule for f in own.check_text("F.scala", code, None, Repo(root=tmp_path))}

    assert rules() == set()
    (tmp_path / "build.sbt").write_text('scalaVersion := "2.11.12"\n')
    assert rules() == {"own-scala-xxe"}
    (tmp_path / "build.sbt").write_text(
        'scalaVersion := "2.12.18"\nlibraryDependencies += "org.scala-lang.modules" %% '
        '"scala-xml" % "2.1.0"\n'
    )
    assert rules() == set()
