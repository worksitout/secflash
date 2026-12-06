"""The written guide for one finding kind: its SF code, why it matters and the steps to fix it,
from the code's preset text (or the preset of the code it repeats).

Uses: core.codes. Used by: app.mcptools.issues (get_issues), oneshot.report.
"""

from typing import Any

from core.codes import by_code, resolve


def guide(check_id: str, category: str) -> dict[str, Any] | None:
    """What the issue's SF code means and how to fix it, in our own words: one code's text, so its
    size doesn't grow with the app. None for a code with no written text (the issue's own fix
    still answers). One example only: the dashboard has the rest, per stack."""
    code = resolve(check_id, category)
    target = by_code(code.same_as) if code.same_as else None
    preset = code.preset or (target.preset if target else None)
    if preset is None:
        return None
    example = preset.snippet or next(iter(preset.examples), None)
    return {
        "code": code.code,
        "name": code.name,
        "why": preset.why,
        "steps": list(preset.steps),
        "false_alarm": preset.false_alarm or None,
        "example": {"for": example.lang, "code": example.code} if example else None,
        "refs": [{"label": label, "url": url} for label, url in preset.refs],
    }
