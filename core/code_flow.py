"""A code finding's data flows as words, for text output: per place, the steps from where request
data comes in to the dangerous call, each a label and a `file:line`. Reads the `flows` list the
code pattern scan stores in a finding's evidence (locations only) and skips anything malformed.
Uses: the standard library only.
Used by: app.services.report_rows (evidence text), app.mcptools.export (Markdown report).
"""

from typing import Any, NamedTuple

LABELS = {"source": "Comes in", "step": "Passes through", "sink": "Ends up"}


class FlowText(NamedTuple):
    line: int  # the place: the line of the dangerous call
    steps: list[tuple[str, str]]  # (label, "file:line"), in the order the data moves
    skipped: int  # places it passes through that weren't stored


def flow_texts(evidence: dict[str, Any] | None) -> list[FlowText]:
    out: list[FlowText] = []
    flows = (evidence or {}).get("flows")
    for flow in flows if isinstance(flows, list) else []:
        if not isinstance(flow, dict) or not isinstance(flow.get("steps"), list):
            continue
        steps = [
            (LABELS[s["kind"]], f"{s['file']}:{s['line']}")
            for s in flow["steps"]
            if isinstance(s, dict) and s.get("kind") in LABELS and s.get("file") and s.get("line")
        ]
        if steps:
            out.append(FlowText(int(flow.get("line") or 0), steps, int(flow.get("skipped") or 0)))
    return out


def skipped_text(n: int) -> str:
    return f"{n} more step{'s' if n != 1 else ''} not listed"
