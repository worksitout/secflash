"""The short body of an alert about one issue: at most one short sentence after the title, only
what the reader must act on. The title already says what and where, and the message links to the
issue, whose page keeps the full explanation (an upload has no git history, and so on).
A leaked key says whether it still works or may not be a real key; any other issue keeps the
first sentence of its summary when that is short, else nothing.
Uses: app.models.Finding. Used by: app.services.alerts.
"""

import re

from app.models import Finding

KEY_CHECKS = ("code.secret.", "keys.")  # worker.jobs (code_secrets, code_upload, js_checks)
SHORT = 120  # the longest first sentence an alert keeps
KEY_WORKS = "The key still works: rotate it now."
KEY_GENERIC = "May not be a real key: check before rotating."
KEY_REVOKED = "Its service no longer accepts the key."
_SENTENCE = re.compile(r"(?<=[.!?])\s+")


def _key_body(f: Finding) -> str:
    evidence = f.evidence or {}
    status = evidence.get("key_status")  # worker.jobs.code_secrets.KEY_STATUS
    if status == "works":
        return KEY_WORKS
    rule = str(evidence.get("rule") or f.check_id.split(".", 2)[-1])
    if rule.startswith("generic"):
        return KEY_GENERIC
    return KEY_REVOKED if status == "revoked" else ""


def alert_body(f: Finding) -> str:
    """The alert's message for this issue: one short sentence, or nothing."""
    if f.check_id.startswith(KEY_CHECKS):
        return _key_body(f)
    first = _SENTENCE.split((f.summary or "").strip(), maxsplit=1)[0]
    return first if len(first) <= SHORT else ""
