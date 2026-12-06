"""The data path of an Opengrep taint finding: where request data comes in, the places it passes
through and the dangerous call it ends up in, as ordered steps of kind, file and line. The
locations in `extra.dataflow_trace` are read (both shapes: the tree of steps Opengrep 2 writes and
the source / variables / sink record of 1.x). The code text beside the source, and beside the
variable the data lands in next, is only looked at for the names flow_names picks out of it (the
key or field read, such as q or password); the text itself is never kept. The source step also
keeps the route a file-based router serves its file at. A path that doesn't look as expected gives
no flow, never a failed scan. Steps can be in other files. Request data read inside the dangerous
call itself is a path of one line (one_line): both ends on that line.
Uses: .flow_names. Used by: worker.jobs.code_patterns (tools reads, own makes, __init__ stores).
"""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from worker.jobs.code_patterns.flow_names import route_of_file, source_names, step_names

SOURCE, STEP, SINK = "source", "step", "sink"
MAX_STEPS = 8  # per place, the two ends included; the rest are counted
MAX_DEPTH = 12  # calls inside calls in an Opengrep 2 trace; deeper than this is no flow
MAX_PLACES = 400  # places read from one trace before it is given up on

Where = tuple[str, int]  # (repo-relative file, line)
Rel = Callable[[str], str]  # Opengrep's path -> repo-relative path
Place = tuple[str, Where, Any]  # (kind, where, the code Opengrep gives for it)
CALLS = ("source_in_call", "through_call", "sink_in_call")  # their code is a function's name


@dataclass(frozen=True)
class Flow:
    steps: tuple[tuple[str, str, int], ...]  # (kind, file, line), in the order the data moves
    skipped: int = 0  # places it passes through that were left out at the cap
    names: tuple[str, ...] = ()  # what the source reads (flow_names): "q", "password"
    route: str = ""  # the route the source comes in through: "/api/login"

    def evidence(self) -> dict[str, Any]:
        """What a finding stores: locations, and on the source step the names and the route
        when there are any."""
        steps: list[dict[str, Any]] = [{"kind": k, "file": f, "line": n} for k, f, n in self.steps]
        if steps and steps[0]["kind"] == SOURCE:
            if self.names:
                steps[0]["names"] = list(self.names)
            if self.route:
                steps[0]["route"] = self.route
        out: dict[str, Any] = {"steps": steps}
        if self.skipped:
            out["skipped"] = self.skipped
        return out


def _where(loc: Any, rel: Rel) -> Where:
    line = int(loc["start"]["line"])
    if line < 1:
        raise ValueError("no line")
    return rel(str(loc["path"])), line


def _vars(items: Any, rel: Rel) -> list[Where]:
    return [_where(v["location"], rel) for v in items or []]


def _call_trace(trace: Any, rel: Rel) -> tuple[list[tuple[Where, list[Where]]], Where]:
    """Opengrep's call trace, from the outside in: each call on the way with the variables inside
    the function it calls, and the place the trace ends at.

    The 1.x shape: ["CliLoc", [location, text]], or for a value that crosses a function
    ["CliCall", [[location, text], [variable, ...], call trace]]. The text is not read here
    (_v1_names looks at the source's for names)."""
    calls: list[tuple[Where, list[Where]]] = []
    while trace[0] == "CliCall":
        (loc, _text), inner, trace = trace[1]
        calls.append((_where(loc, rel), _vars(inner, rel)))
    if trace[0] != "CliLoc":
        raise ValueError("unknown call trace")
    return calls, _where(trace[1][0], rel)


def _path(trace: dict[str, Any], rel: Rel) -> list[Where]:
    """Every place on the path, source first, sink last. On the source side the data starts
    inside the innermost call and comes out; on the sink side it goes in."""
    out_calls, source = _call_trace(trace["taint_source"], rel)
    in_calls, sink = _call_trace(trace["taint_sink"], rel)
    path = [source]
    for call, inner in reversed(out_calls):
        path += [*inner, call]
    path += _vars(trace.get("intermediate_vars"), rel)
    for call, inner in in_calls:
        path += [call, *inner]
    return [*path, sink]


def _v1_names(trace: dict[str, Any]) -> tuple[str, ...]:
    """The names of a 1.x trace: from the source's text (the innermost CliLoc of taint_source),
    else the first variable after it (inside the calls it comes out of, then the others)."""
    try:
        node, inners = trace["taint_source"], []
        while node[0] == "CliCall":
            _, inner, node = node[1]
            inners.append(inner or [])
        source = node[1][1] if node[0] == "CliLoc" and len(node[1]) > 1 else None
        if names := source_names(source):
            return names
        after = [v for inner in reversed(inners) for v in inner]
        after += list(trace.get("intermediate_vars") or [])
        return step_names(after[0].get("content")) if after else ()
    except (KeyError, IndexError, TypeError, ValueError, AttributeError):
        return ()


def _tree(steps: Any, rel: Rel, out: list[Place], depth: int = 0) -> None:
    """Opengrep 2's trace, flattened in the order the data moves: a list of steps, each
    {"kind", "location", "content", "children"}. The kinds are source, source_in_call, through,
    through_call, parameter, return, sink_in_call and sink; the three calls carry the path inside
    the function called as children. A call the source is in comes after its children (the data
    comes out of it); every other call comes before them (the data goes in). The content is the
    code at the location: it is carried along for _names, never stored."""
    if not isinstance(steps, list) or depth > MAX_DEPTH:
        raise ValueError("unknown trace")
    for step in steps:
        kind, here = str(step["kind"]), _where(step["location"], rel)
        place = (kind, here, step.get("content"))
        children = step.get("children") or []
        if kind != "source_in_call":
            out.append(place)
        if children:
            _tree(children, rel, out, depth + 1)
        if kind == "source_in_call":
            out.append(place)
        if len(out) > MAX_PLACES:
            raise ValueError("too long")


def _names(source: Any, after: list[Place]) -> tuple[str, ...]:
    """What the source reads: the key or field in its own code (request.form["host"]), else the
    variable it lands in, when the first place after it is one (host). Calls on the way are
    skipped: their code is the name of a function, not of the data."""
    if names := source_names(source):
        return names
    for kind, _, content in after:
        if kind in CALLS:
            continue
        return step_names(content) if kind in ("through", "parameter") else ()
    return ()


def _tree_path(steps: Any, rel: Rel) -> tuple[list[Where], tuple[str, ...]]:
    """Source first, sink last, and the names read at the source. A trace has at most one of
    each end, and one whose code has no place in a file is left out by Opengrep: without both
    ends there is no flow to show."""
    flat: list[Place] = []
    _tree(steps, rel, flat)
    kinds = [kind for kind, _, _ in flat]
    first = kinds.index("source")
    last = len(kinds) - 1 - kinds[::-1].index("sink")
    if last < first:
        raise ValueError("sink before source")
    names = _names(flat[first][2], flat[first + 1 : last + 1])
    return [where for _, where, _ in flat[first : last + 1]], names


def one_line(file: str, line: int, names: tuple[str, ...] = (), route: str = "") -> Flow:
    """Request data read inside the dangerous call itself (query(`... ${req.body.email}`)): a
    path of one line, traced all the same, so rating.py sees it."""
    return Flow(((SOURCE, file, line), (SINK, file, line)), 0, names, route or route_of_file(file))


def read_flow(trace: Any, rel: Rel) -> Flow | None:
    """The flow of one result's `extra.dataflow_trace`, or None when there is none: no trace or
    an unknown shape. A source and sink on one line with nothing between is a path of one line."""
    if not isinstance(trace, dict | list):
        return None
    try:
        if isinstance(trace, list):
            places, names = _tree_path(trace, rel)
        else:
            places, names = _path(trace, rel), _v1_names(trace)
        source, *between, sink = places
    except (KeyError, IndexError, TypeError, ValueError, AttributeError):
        return None
    # Opengrep often names one place twice (a parameter is the source and the first variable).
    middle: list[Where] = []
    for where in between:
        if where != (middle[-1] if middle else source):
            middle.append(where)
    if middle and middle[-1] == sink:
        middle.pop()
    if not middle and source == sink:
        return one_line(*source, names)
    room = MAX_STEPS - 2
    steps = [(SOURCE, *source), *((STEP, *w) for w in middle[:room]), (SINK, *sink)]
    return Flow(tuple(steps), max(0, len(middle) - room), names, route_of_file(source[0]))
