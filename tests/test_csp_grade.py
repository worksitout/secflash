"""Tests for the content security policy grade (Google's CSP Evaluator) in the headers check: the
evaluator's results turned into findings, SF-SEC-104 dropped when browsers ignore
'unsafe-inline', and a run with the real evaluator against the fake test site when Node and
infra/csp-evaluator's node_modules are there (skipped otherwise).

Uses: worker.jobs.security.csp_grade, worker.jobs.security.headers, core.codes, tests.site.
Used by: pytest.
"""

import shutil

import pytest

from core.codes import resolve
from core.targets import guarded_client
from tests.site.server import FakeSite
from worker.jobs.security import csp_grade
from worker.jobs.security.headers import look_at

BASE = {"status": 200, "final_url": "https://x.example/"}
# The evaluator's answers, as run-csp.mjs gave them for these policies (csp_evaluator 1.1.8).
WEAK = "script-src 'self' https://www.google.com https: 'unsafe-eval' 'unsafe-inline'; scirpt-src x"
WEAK_FOUND = [
    {"type": 301, "severity": 10, "directive": "script-src", "value": "'unsafe-inline'"},
    {"type": 302, "severity": 50, "directive": "script-src", "value": "'unsafe-eval'"},
    {"type": 303, "severity": 10, "directive": "script-src", "value": "https:"},
    {"type": 300, "severity": 10, "directive": "object-src", "value": ""},
    {"type": 305, "severity": 50, "directive": "script-src", "value": "'self'"},
    {"type": 305, "severity": 10, "directive": "script-src", "value": "https://www.google.com"},
    {"type": 101, "severity": 20, "directive": "scirpt-src", "value": ""},
]
NONCE = "script-src 'nonce-abcdefgh12345' 'unsafe-inline'; object-src 'none'; base-uri 'none'"
NONCE_FOUND = [
    {"type": 405, "severity": 100, "directive": "script-src", "value": "'unsafe-inline'"}
]
GOOD_FOUND = [{"type": 305, "severity": 50, "directive": "default-src", "value": "'self'"}]


def _by_id(findings: list) -> dict:  # type: ignore[type-arg]
    return {f.check_id: f for f in findings}


def test_codes() -> None:
    assert resolve("headers.csp_bypass_host").code == "SF-SEC-115"
    assert resolve("headers.csp_weak").code == "SF-SEC-116"
    assert resolve("headers.csp_syntax").code == "SF-SEC-117"
    assert resolve("headers.hsts_preload").code == "SF-SEC-118"


def test_weak_policy_findings() -> None:
    out = _by_id(csp_grade.findings_for("https://x.example/", WEAK, WEAK_FOUND, BASE))
    assert set(out) == {"headers.csp_bypass_host", "headers.csp_weak", "headers.csp_syntax"}
    bypass = out["headers.csp_bypass_host"]
    assert bypass.severity == "medium" and "https://www.google.com" in bypass.summary
    weak = out["headers.csp_weak"]
    assert weak.severity == "medium"  # a bare https: and no object-src are high
    assert weak.evidence["problems"] == [
        "script-src lets scripts turn text into code ('unsafe-eval')",
        "script-src allows scripts from any site through https:",
        "object-src is not set",
    ]  # 'unsafe-inline' is SF-SEC-104's; 'unsafe-eval' is kept though the evaluator says "maybe"
    assert out["headers.csp_syntax"].evidence["problems"] == [
        "scirpt-src is not a directive browsers know"
    ]


def test_maybes_alone_are_silent() -> None:
    assert (
        csp_grade.findings_for("https://x.example/", "default-src 'self'", GOOD_FOUND, BASE) == []
    )


def test_unsafe_eval_alone_is_an_info_gap() -> None:
    policy = "default-src 'self'; script-src 'self' 'unsafe-eval'; object-src 'none'"
    found = [{"type": 302, "severity": 50, "directive": "script-src", "value": "'unsafe-eval'"}]
    (weak,) = csp_grade.findings_for("https://x.example/", policy, found, BASE)
    assert weak.check_id == "headers.csp_weak" and weak.severity == "info"
    assert "'unsafe-eval'" in (weak.summary or "")


def test_inline_ignored_drops_sf_sec_104(monkeypatch: pytest.MonkeyPatch) -> None:
    from core.findings import Category, FindingIn, Severity

    monkeypatch.setattr(csp_grade, "evaluate", lambda policies: {NONCE: NONCE_FOUND})
    old = FindingIn(
        check_id="headers.csp_unsafe_inline",
        category=Category.security,
        severity=Severity.info,
        title="CSP allows inline scripts",
        location="https://x.example/",
    )
    page = {"url": "https://x.example/", "headers": {"content-security-policy": NONCE}, **BASE}
    out, ran = csp_grade.grade([old], [page])
    assert ran and out == []


def test_not_installed_keeps_everything(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(csp_grade, "evaluate", lambda policies: None)
    page = {"url": "u", "headers": {"content-security-policy": WEAK}, **BASE}
    assert csp_grade.grade([], [page]) == ([], False)


def test_two_policies_are_not_graded() -> None:
    assert not csp_grade.single("default-src *, script-src 'self'")
    assert csp_grade.evaluate(["default-src *, script-src 'self'"]) == {}


needs_evaluator = pytest.mark.skipif(
    shutil.which("node") is None or csp_grade.runner() is None,
    reason="Node or infra/csp-evaluator/node_modules is missing (npm ci there to run it)",
)


@needs_evaluator
def test_real_evaluator_answers() -> None:
    got = csp_grade.evaluate([WEAK, NONCE])
    assert got is not None
    assert {f["type"] for f in got[WEAK]} >= {300, 301, 303, 305, 101}
    assert csp_grade.inline_ignored(got[NONCE])


@needs_evaluator
def test_fake_site_weak_policy(allow_local: None) -> None:
    with FakeSite("good") as site:
        site.changes["headers"] = {"Content-Security-Policy": WEAK}
        with guarded_client(timeout=5, only_hosts=["127.0.0.1"]) as c:
            look = look_at(c, site.url + "/")
        out, ran = csp_grade.grade(look.findings, [look.page])
    ids = _by_id(out)
    assert ran
    assert {"headers.csp_bypass_host", "headers.csp_weak", "headers.csp_syntax"} <= set(ids)
    assert "headers.csp_unsafe_inline" in ids  # really in force here: no nonce


@needs_evaluator
def test_fake_site_good_policy_is_silent(allow_local: None) -> None:
    with FakeSite("good") as site:
        with guarded_client(timeout=5, only_hosts=["127.0.0.1"]) as c:
            look = look_at(c, site.url + "/")
        out, ran = csp_grade.grade([], [look.page])
    assert ran and out == []
