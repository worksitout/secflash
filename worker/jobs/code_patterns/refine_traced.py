"""One hole found by two tools is reported once, with the path: a gosec hit is dropped when an
Opengrep hit of the same category in the same file was traced through its line (the dangerous
call's line, or a line the request data passes on the way, such as the line that builds the SQL
text gosec flags). On other lines gosec's hit stays (a command run with a variable that is not
request data, an argument list). Two tools on one line were already one place (to_findings); this
also drops gosec's rule from the finding, so the issue reads as the traced one.
Uses: .rules (rule_of), .tools (Hit). Used by: .refine.
"""

from worker.jobs.code_patterns.rules import rule_of
from worker.jobs.code_patterns.tools import Hit

# The tools whose hits give way to a traced Opengrep hit on the same lines.
GIVE_WAY = frozenset({"gosec"})


def _category(hit: Hit) -> str:
    rule = rule_of(hit.tool, hit.rule)
    return rule.category if rule else ""


def traced_first(hits: list[Hit]) -> list[Hit]:
    """The hits without the ones a traced Opengrep hit already covers (see the module)."""
    traced: dict[tuple[str, str], set[int]] = {}
    for h in hits:
        if h.tool != "opengrep" or h.flow is None:
            continue
        lines = traced.setdefault((_category(h), h.file), set())
        lines.add(h.line)
        lines.update(line for _, file, line in h.flow.steps if file == h.file)
    if not traced:
        return hits
    return [
        h
        for h in hits
        if h.tool not in GIVE_WAY or h.line not in traced.get((_category(h), h.file), set())
    ]
