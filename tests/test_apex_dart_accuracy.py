"""Tests for the Apex and Dart accuracy round: a Visualforce page whose controller fills the value
it prints raw from the page's parameters is a traced finding, and the Apex Opengrep hits the file
shows to be safe are dropped (a redirect to "/" and a record id, an address kept on the site by
the project's helper, a query value matched whole against a pattern) while the unsafe ones stay.
Our own samples, written for these tests.
Uses: worker.jobs.code_patterns (own, refine, tools, flow). Used by: pytest.
"""

from pathlib import Path

from worker.jobs.code_patterns import tools
from worker.jobs.code_patterns.flow import SINK, SOURCE, STEP, Flow
from worker.jobs.code_patterns.refine import refine

CONTROLLER = """public with sharing class SearchController {
    public String term { get; private set; }

    public SearchController() {
        term = ApexPages.currentPage().getParameters().get('q');
    }
}
"""
PAGE = """<apex:page controller="SearchController">
    <apex:outputText escape="false" value="You searched for {!term}"/>
</apex:page>
"""


def test_a_page_value_its_controller_fills_from_the_url_is_traced(tmp_path: Path) -> None:
    (tmp_path / "src" / "classes").mkdir(parents=True)
    (tmp_path / "src" / "pages").mkdir()
    (tmp_path / "src" / "classes" / "SearchController.cls").write_text(CONTROLLER, "utf-8")
    (tmp_path / "src" / "pages" / "Search.page").write_text(PAGE, "utf-8")
    got = tools.collect(tmp_path, [], [])
    assert "src/pages/Search.page" in got.views
    res = tools.run_own(tmp_path, ["src/pages/Search.page"])
    (hit,) = [h for h in res.hits if h.rule.startswith("own-apex-vf")]
    assert (hit.rule, hit.line) == ("own-apex-vf-xss", 2)
    assert hit.flow is not None
    assert hit.flow.steps[0] == (SOURCE, "src/classes/SearchController.cls", 5)


def test_without_its_controller_the_value_is_a_note(tmp_path: Path) -> None:
    (tmp_path / "pages").mkdir()
    (tmp_path / "pages" / "Search.page").write_text(PAGE, "utf-8")
    res = tools.run_own(tmp_path, ["pages/Search.page"])
    assert [(h.rule, h.line) for h in res.hits] == [("own-apex-vf-xss-value", 2)]


REDIRECTS = """public with sharing class Nav {
    public Id parentId { get; set; }
    public PageReference cancel() {
        return new PageReference('/' + parentId);
    }
    public PageReference open() {
        String next = ApexPages.currentPage().getParameters().get('next');
        return new PageReference('/' + next);
    }
    public PageReference back() {
        String ret = UTIL_String.getInternalUrlPath(
            ApexPages.currentPage().getParameters().get('retURL'));
        return new PageReference(ret);
    }
}
"""
SEARCH = """public with sharing class Lookup {
    private static final Pattern SAFE = Pattern.compile('^[A-Za-z_]+ = \\'[A-Za-z0-9]+\\'$');
    @RemoteAction
    public static List<List<SObject>> find(String term, String filter, String sort) {
        String sWhere = '';
        if (!SAFE.matcher(filter).matches()) {
            throw new IllegalArgumentException('filter');
        }
        sWhere = ' WHERE ' + filter;
        String sOrder = ' ORDER BY ' + sort;
        return Search.query('FIND \\'x\\' RETURNING Contact(Id' + sWhere + ')');
    }
}
"""


def _hit(rule: str, file: str, sink: int, *steps: int) -> tools.Hit:
    path = ((SOURCE, file, steps[0]),) + tuple((STEP, file, s) for s in steps[1:])
    flow = Flow(steps=(*path, (SINK, file, sink)), skipped=0, names=(), route="")
    return tools.Hit("opengrep", rule, file, sink, "", "", flow)


def test_apex_hits_the_file_shows_safe_are_dropped(tmp_path: Path) -> None:
    (tmp_path / "Nav.cls").write_text(REDIRECTS, "utf-8")
    (tmp_path / "Lookup.cls").write_text(SEARCH, "utf-8")
    hits = [
        _hit("sf-apex-redirect", "Nav.cls", 4, 2),  # '/' + an Id field
        _hit("sf-apex-redirect", "Nav.cls", 8, 7),  # '/' + the parameter: '//evil.example'
        _hit("sf-apex-redirect", "Nav.cls", 12, 11),  # through the site's own URL helper
        _hit("sf-apex-sql", "Lookup.cls", 11, 4, 9),  # matched whole against a pattern
        _hit("sf-apex-sql", "Lookup.cls", 11, 4, 10),  # pasted as it came
    ]
    kept = [(h.rule, h.line, h.flow.steps[-2][2]) for h in refine(tmp_path, hits)]
    assert kept == [("sf-apex-redirect", 8, 7), ("sf-apex-sql", 11, 10)]
