"""Tests for the SSL Labs grade helper in the TLS check (pure, no network).

Uses: worker.jobs.tls. Used by: pytest.
"""

from core.findings import Severity
from worker.jobs.tls import ssllabs_finding


def test_ssllabs_finding_only_when_ready() -> None:
    assert ssllabs_finding("IN_PROGRESS", None, "x.example") is None
    assert ssllabs_finding("DNS", None, "x.example") is None
    assert ssllabs_finding("READY", None, "x.example") is None  # ready but no grade


def test_ssllabs_finding_grades() -> None:
    assert ssllabs_finding("READY", "A+", "x.example").severity is Severity.ok
    assert ssllabs_finding("READY", "A", "x.example").severity is Severity.ok
    assert ssllabs_finding("READY", "B", "x.example").severity is Severity.info
    assert ssllabs_finding("READY", "C", "x.example").severity is Severity.medium
    assert ssllabs_finding("READY", "T", "x.example").severity is Severity.medium  # untrusted
    f = ssllabs_finding("READY", "A+", "x.example")
    assert f.check_id == "tls.grade" and f.evidence["grade"] == "A+"
