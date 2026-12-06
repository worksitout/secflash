"""Tests for the Visuals page's builders, with no database: the data paths graph from stored flows
(entry, middle, sink, the cap, malformed flows, the other files on the way, the kind of data from
the names a source reads, its route or its path, names and routes that don't look right),
what sits in a folder (by issues, by files read, drilling down), the per-folder file counts the
pattern scan keeps, and the time frame of the open issue points.

Uses: app.services (visuals, visual_folders), worker.jobs.code_patterns.files. Used by: pytest.
"""

from datetime import UTC, date, datetime
from typing import Any

from app.services.visual_folders import folder_level
from app.services.visuals import IssueRow, data_kind, in_frame, paths_graph, sink_of
from worker.jobs.code_patterns.files import MAX_FOLDERS, folder_counts


def _flow(*steps: tuple[str, str, int], line: int = 0) -> dict[str, Any]:
    return {"line": line, "steps": [{"kind": k, "file": f, "line": n} for k, f, n in steps]}


def _code(fid: int, sev: str, cat: str, *flows: dict[str, Any], file: str = "") -> IssueRow:
    ev: dict[str, Any] = {"category": cat, "file": file or "app/x.py"}
    if flows:
        ev["flows"] = list(flows)
    return IssueRow(fid, sev, f"issue {fid}", ev)


def test_sink_groups_follow_the_code_category() -> None:
    assert sink_of("sql") == ("sql", "Database query")
    assert sink_of("nosql")[0] == "sql"
    assert sink_of("ssrf") == ("request", "Outside request")
    assert sink_of("archive")[0] == "path"
    assert sink_of("exec")[0] == "loading"
    assert sink_of("crypto") == ("other", "Other")
    assert sink_of("")[0] == "other"


def test_one_edge_per_path_with_its_three_boxes() -> None:
    flow = _flow(
        ("source", "web/search.py", 10),
        ("step", "web/search.py", 12),
        ("step", "db/query.py", 30),
        ("sink", "db/query.py", 41),
    )
    g = paths_graph([_code(7, "critical", "sql", flow)])
    assert g["total"] == 1 and g["shown"] == 1
    (edge,) = g["edges"]
    assert edge["finding_id"] == 7 and edge["severity"] == "critical" and edge["title"] == "issue 7"
    assert edge["entry"] == "e:web/search.py:10"
    # The middle is the file of the last step before the call.
    assert edge["middle"] == "m:db/query.py"
    assert edge["sink"] == "s:sql"
    assert edge["start"] == "web/search.py:10" and edge["end"] == "db/query.py:41"
    assert edge["via"] == ["web/search.py", "db/query.py"]
    assert "_line" not in edge
    assert g["entries"] == [
        {
            "id": "e:web/search.py:10",
            "file": "web/search.py",
            "line": 10,
            "label": "search.py:10",
            "kind": "search",
            "names": [],  # a scan from before names were kept: the path decides the kind
            "route": None,
            "issues": 1,
        }
    ]
    assert g["middles"] == [
        {
            "id": "m:db/query.py",
            "file": "db/query.py",
            "label": "query.py",
            "lines": [30],
            "others": [],
            "issues": 1,
        }
    ]
    assert g["sinks"] == [{"id": "s:sql", "group": "sql", "label": "Database query", "issues": 1}]


def test_straight_to_the_call_passes_through_the_calls_own_file() -> None:
    g = paths_graph(
        [_code(1, "medium", "xss", _flow(("source", "a/v.py", 3), ("sink", "a/v.py", 9)))]
    )
    (edge,) = g["edges"]
    assert edge["middle"] == "m:a/v.py" and edge["sink"] == "s:page" and edge["via"] == []
    assert g["middles"][0]["lines"] == [9]


def test_a_middle_names_the_other_files_on_the_way() -> None:
    flow = _flow(
        ("source", "api/orders.py", 5),
        ("step", "svc/orders.py", 20),
        ("step", "svc/money.py", 31),
        ("step", "db/orders.py", 12),
        ("sink", "db/orders.py", 40),
    )
    (middle,) = paths_graph([_code(1, "critical", "sql", flow)])["middles"]
    assert middle["file"] == "db/orders.py" and middle["lines"] == [12]
    assert middle["others"] == ["svc/money.py", "svc/orders.py"]


def test_two_flows_with_one_route_are_one_edge_and_boxes_are_shared() -> None:
    same = _flow(("source", "a.py", 1), ("step", "b.py", 2), ("sink", "b.py", 5))
    again = _flow(("source", "a.py", 1), ("step", "b.py", 3), ("sink", "b.py", 8))
    other = _flow(("source", "c.py", 4), ("step", "b.py", 2), ("sink", "b.py", 5))
    g = paths_graph(
        [_code(1, "medium", "shell", same, again, other), _code(2, "info", "shell", same)]
    )
    assert g["total"] == 3
    assert [m["id"] for m in g["middles"]] == ["m:b.py"]
    assert g["middles"][0]["issues"] == 2
    assert [e["id"] for e in g["entries"]] == ["e:a.py:1", "e:c.py:4"]
    assert g["entries"][0]["issues"] == 2


def test_worst_first_and_capped_with_the_total() -> None:
    rows = [
        _code(i, sev, "path", _flow(("source", f"f{i}.py", 1), ("sink", "s.py", 2)))
        for i, sev in enumerate(["info", "medium", "critical", "info", "critical"], start=1)
    ]
    g = paths_graph(rows, cap=3)
    assert g["total"] == 5 and g["shown"] == 3
    assert g["entries_total"] == 5 and g["middles_total"] == 1
    assert [e["finding_id"] for e in g["edges"]] == [3, 5, 2]
    # Only boxes of shown lines are listed.
    assert {e["id"] for e in g["entries"]} == {"e:f3.py:1", "e:f5.py:1", "e:f2.py:1"}


def test_issues_without_a_usable_flow_are_left_out() -> None:
    rows = [
        _code(1, "critical", "sql"),  # no flows
        _code(2, "critical", "sql", {"steps": "nope"}),
        _code(3, "critical", "sql", _flow(("source", "a.py", 1))),  # one step only
        _code(4, "critical", "sql", {"steps": [{"kind": "source", "file": "a.py", "line": "1"}]}),
        IssueRow(5, "ok", "passed", {"flows": [_flow(("source", "a.py", 1), ("sink", "a.py", 2))]}),
        IssueRow(6, "critical", "odd", {"flows": "x"}),
    ]
    g = paths_graph(rows)
    assert g == {
        "total": 0,
        "shown": 0,
        "entries_total": 0,
        "middles_total": 0,
        "entries": [],
        "middles": [],
        "sinks": [],
        "edges": [],
    }


def test_sinks_keep_the_columns_order() -> None:
    rows = [
        _code(1, "info", "redirect", _flow(("source", "a.py", 1), ("sink", "a.py", 2))),
        _code(2, "info", "sql", _flow(("source", "a.py", 1), ("sink", "a.py", 3))),
        _code(3, "info", "jwt", _flow(("source", "a.py", 1), ("sink", "a.py", 4))),
    ]
    assert [s["group"] for s in paths_graph(rows)["sinks"]] == ["sql", "redirect", "other"]


def test_kind_of_data_comes_from_the_words_of_the_source_path() -> None:
    assert data_kind("src/app/api/login/route.ts") == "signin"
    assert data_kind("app/views/resetPassword.py") == "signin"
    assert data_kind("profile/edit_view.py") == "personal"
    assert data_kind("pay/checkout.go") == "payment"
    assert data_kind("src/app/api/upload/route.ts") == "files"
    assert data_kind("handlers/redirect.php") == "addresses"
    assert data_kind("src/app/search/page.tsx") == "search"
    assert data_kind("src/app/api/orders/route.ts") == "other"
    # Whole words only: "named" is not "name", "profiler" not "profile".
    assert data_kind("lib/named.py") == "other" and data_kind("lib/profiler.py") == "other"
    flow = _flow(("source", "api/search.py", 1), ("sink", "db.py", 2))
    assert paths_graph([_code(1, "info", "sql", flow)])["entries"][0]["kind"] == "search"


def _named(file: str, names: Any = None, route: Any = None, line: int = 1) -> dict[str, Any]:
    flow = _flow(("source", file, line), ("sink", "db.py", 9))
    if names is not None:
        flow["steps"][0]["names"] = names
    if route is not None:
        flow["steps"][0]["route"] = route
    return flow


def test_kind_of_data_comes_from_the_names_first_then_the_route_then_the_path() -> None:
    assert data_kind("app/views.py", ["password"]) == "signin"
    assert data_kind("app/views.py", ["returnUrl"]) == "addresses"  # camelCase split
    assert data_kind("app/views.py", ["q"]) == "search"
    assert data_kind("app/views.py", ["upload_file"]) == "files"
    assert data_kind("app/views.py", ["first_name"]) == "personal"
    assert data_kind("app/views.py", ["card_number"]) == "payment"
    # The names win over the path; a name that says nothing leaves it to the route, then the path.
    assert data_kind("src/app/search/page.tsx", ["host"]) == "addresses"
    assert data_kind("app/views.py", ["cmd"], "/api/login") == "signin"
    assert data_kind("app/upload.py", ["cmd"], "/api/run") == "files"
    assert data_kind("app/views.py", ["cmd"], "/api/run") == "other"


def test_an_entry_shows_its_names_and_is_labelled_with_its_route() -> None:
    rows = [
        _code(1, "critical", "sql", _named("app/views.py", ["host"], "/ping", line=10)),
        _code(2, "medium", "path", _named("app/views.py", ["file", "host"], line=10)),
        _code(3, "medium", "xss", _named("app/other.py", ["q"], line=4)),
    ]
    entries = {e["id"]: e for e in paths_graph(rows)["entries"]}
    ping = entries["e:app/views.py:10"]
    # Two paths from one place: their names together, at most three, and the route either has.
    assert ping["names"] == ["host", "file"] and ping["route"] == "/ping"
    assert ping["label"] == "/ping" and ping["kind"] == "files"  # files is listed before addresses
    other = entries["e:app/other.py:4"]
    assert other["label"] == "other.py:4" and other["route"] is None and other["kind"] == "search"


def test_names_and_routes_that_dont_look_right_are_left_out() -> None:
    bad_names = ["ok", "has space", "x" * 41, 7, None, "пароль", "a\nb", "ok", "two", "three"]
    rows = [
        _code(1, "medium", "sql", _named("a.py", bad_names, "/fine", line=1)),
        _code(2, "medium", "sql", _named("b.py", "password", "no-slash", line=1)),
        _code(3, "medium", "sql", _named("c.py", [], "/" + "x" * 90, line=1)),
        _code(4, "medium", "sql", _named("d.py", ["q"], "/a b?c=1", line=1)),
    ]
    entries = {e["file"]: e for e in paths_graph(rows)["entries"]}
    assert entries["a.py"]["names"] == ["ok", "two", "three"]
    assert entries["a.py"]["route"] == "/fine"
    assert entries["b.py"]["names"] == [] and entries["b.py"]["label"] == "b.py:1"
    assert entries["c.py"]["route"] is None
    assert entries["d.py"]["route"] is None and entries["d.py"]["names"] == ["q"]


def test_names_on_a_step_that_is_not_the_source_are_not_read() -> None:
    flow = _flow(("source", "a.py", 1), ("step", "a.py", 2), ("sink", "b.py", 3))
    flow["steps"][1]["names"] = ["password"]
    (entry,) = paths_graph([_code(1, "medium", "sql", flow)])["entries"]
    assert entry["names"] == [] and entry["kind"] == "other"


def _at(fid: int, sev: str, file: str) -> IssueRow:
    return IssueRow(fid, sev, "t", {"file": file})


ROWS = [
    _at(1, "critical", "api/routes/a.py"),
    _at(2, "medium", "api/routes/a.py"),
    _at(3, "medium", "api/services/b.py"),
    _at(4, "info", "api/main.py"),
    _at(5, "medium", "web/src/x.ts"),
    _at(6, "info", "README.md"),
    IssueRow(7, "critical", "no file", {"url": "https://x"}),
    _at(8, "ok", "web/y.ts"),
]


def test_folders_by_issues_when_no_file_counts_are_stored() -> None:
    out = folder_level(ROWS, None)
    assert out["size_by"] == "issues" and out["path"] == "" and out["total"] == 6
    assert [(b["name"], b["kind"], b["issues"]) for b in out["blocks"]] == [
        ("api/", "folder", 4),
        ("README.md", "file", 1),
        ("web/", "folder", 1),
    ]
    api = out["blocks"][0]
    assert (api["critical"], api["medium"], api["info"], api["files"]) == (1, 2, 1, None)
    assert api["finding_ids"] == [1, 2, 3, 4] and api["path"] == "api"


def test_drilling_into_any_folder_lists_its_folders_and_files() -> None:
    out = folder_level(ROWS, None, "api")
    assert [(b["path"], b["name"], b["issues"]) for b in out["blocks"]] == [
        ("api/routes", "routes/", 2),
        ("api/main.py", "main.py", 1),
        ("api/services", "services/", 1),
    ]
    deep = folder_level(ROWS, None, "api/routes/")
    assert [(b["path"], b["kind"]) for b in deep["blocks"]] == [("api/routes/a.py", "file")]
    assert folder_level(ROWS, None, "nope")["blocks"] == []


def test_folders_sized_by_files_read_with_the_rest_in_one_block() -> None:
    read = ["api/routes/a.py", "api/routes/c.py", "api/services/b.py", "api/main.py", "api/x.py"]
    counts = folder_counts([*read, "core/one.py", "core/two.py", "README.md", "setup.py"])
    top = folder_level(ROWS, counts)
    assert top["size_by"] == "files"
    sized = {b["path"]: (b["files"], b["issues"]) for b in top["blocks"]}
    # A folder with no open issue shows too; web isn't in the counts, but holds a file.
    assert sized == {
        "api": (5, 4),
        "core": (2, 0),
        "README.md": (1, 1),
        "/": (1, 0),
        "web": (1, 1),
    }
    assert next(b for b in top["blocks"] if b["path"] == "/")["name"] == "1 other file"
    inner = folder_level(ROWS, counts, "api")
    assert {b["path"]: b["files"] for b in inner["blocks"]} == {
        "api/routes": 2,
        "api/services": 1,
        "api/main.py": 1,
        "api/*": 1,
    }
    # Two levels down nothing is counted: sized by issues again.
    assert folder_level(ROWS, counts, "api/routes")["size_by"] == "issues"


def test_folder_counts_two_levels_down_and_capped() -> None:
    assert folder_counts(["a/b/c.py", "a/d.py", "top.py", "a/b/e/f.py"]) == {
        "/": 1,
        "a": 3,
        "a/*": 1,
        "a/b": 2,
    }
    many = folder_counts([f"f{i}/x/y.py" for i in range(400)])
    assert len(many) == MAX_FOLDERS


def test_points_in_a_frame_include_both_days() -> None:
    def at(day: int, hour: int = 12) -> dict[str, Any]:
        return {"at": datetime(2026, 11, day, hour, tzinfo=UTC)}

    points = [at(1), at(2, 0), at(3, 23), at(4)]
    assert in_frame(points, date(2026, 11, 2), date(2026, 11, 3)) == [at(2, 0), at(3, 23)]
    assert in_frame(points, None, date(2026, 11, 1)) == [at(1)]
    assert in_frame(points, None, None) == points
