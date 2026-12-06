"""refine_redirect: an Opengrep redirect hit in Scala whose address starts with a path on the
app's own site is dropped; one the traced data can start is kept.
Uses: worker.jobs.code_patterns.refine, .tools (Hit), .flow (Flow). Used by: pytest.
"""

from pathlib import Path

from worker.jobs.code_patterns.flow import Flow
from worker.jobs.code_patterns.refine import refine
from worker.jobs.code_patterns.tools import Hit

CODE = """class IssuesController {
  get("/:owner/:repo/search") { repository =>
    val q = request.getParameter("q")
    redirect(s"/${repository.owner}/${repository.name}/search?q=$q")
  }
  get("/:owner/:repo/jump") { repository =>
    val target = params("to")
    redirect(s"/$target")
  }
  get("/back") { _ =>
    redirect(params("uri"))
  }
  post("/:owner/:repo/comment") { repository =>
    val id = params("id")
    redirect(
      s"/${repository.owner}/${repository.name}/issues/$id"
    )
  }
  get("/fixed") { _ =>
    val page = params("page")
    redirect(s"/wiki/$page")
  }
  get("/from-param") { _ =>
    val owner = params("owner")
    redirect(s"/${owner}/settings")
  }
}
"""


def _hit(source: int, sink: int, names: tuple[str, ...]) -> Hit:
    rel = "app/IssuesController.scala"
    flow = Flow(steps=(("source", rel, source), ("sink", rel, sink)), names=names)
    return Hit("opengrep", "sf-scala-redirect", rel, sink, flow=flow)


def test_redirects_to_a_path_on_the_own_site_are_dropped(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "IssuesController.scala").write_text(CODE, encoding="utf-8")
    hits = [
        _hit(3, 4, ("q",)),  # dropped: the query comes after /owner/name
        _hit(7, 8, ("target",)),  # kept: "/" then the value, so "//host" is possible
        _hit(11, 11, ()),  # kept: the whole address from the request
        _hit(14, 16, ("id",)),  # dropped: address on the next line, after /owner/name
        _hit(20, 21, ("page",)),  # dropped: a fixed first segment
        _hit(24, 25, ("owner",)),  # kept: the first segment is the traced value
    ]
    kept = sorted(h.line for h in refine(tmp_path, hits))
    assert kept == [8, 11, 25]


SWIFT = """struct WebController {
    func update(request: Request, context: Context) async throws -> Response {
        let id = try context.parameters.require("id")
        return .redirect(to: "/view/\\(id)", type: .found)
    }
    func login(request: Request, context: Context) async throws -> Response {
        return .redirect(to: request.uri.queryParameters.get("from") ?? "/", type: .found)
    }
    func jump(request: Request, context: Context) async throws -> Response {
        let next = try context.parameters.require("next")
        return .redirect(to: "/\\(next)/home", type: .found)
    }
}
"""


def test_swift_redirects_to_a_path_on_the_own_site_are_dropped(tmp_path: Path) -> None:
    (tmp_path / "Web.swift").write_text(SWIFT, encoding="utf-8")

    def hit(source: int, sink: int, names: tuple[str, ...]) -> Hit:
        flow = Flow(
            steps=(("source", "Web.swift", source), ("sink", "Web.swift", sink)), names=names
        )
        return Hit("opengrep", "sf-swift-redirect", "Web.swift", sink, flow=flow)

    kept = refine(tmp_path, [hit(3, 4, ("id",)), hit(7, 7, ()), hit(10, 11, ("next",))])
    assert sorted(h.line for h in kept) == [7, 11]


def test_other_rules_and_tools_are_left_as_they_are(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "IssuesController.scala").write_text(CODE, encoding="utf-8")
    hit = _hit(3, 4, ("q",))
    other = Hit("opengrep", "sf-scala-xss", hit.file, hit.line, flow=hit.flow)
    assert refine(tmp_path, [other]) == [other]
