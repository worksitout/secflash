"""Tests for Betterleaks in gitleaks' place (worker.jobs.secret_tool) and for key checks: which
program runs and with which arguments, that gitleaks still gets the arguments it always got, what
a Betterleaks report turns into, and what a key's service answer does to a finding.

tests/fixtures/code_scan/betterleaks.json is WRITTEN FROM DOCUMENTATION, not recorded: Betterleaks
is not installed where this was written. Its field names are those of `report.Finding` in
Betterleaks 1.10.1 (report/finding.go, report/validation_status.go); the values are made up.
scripts/check_betterleaks.sh prints what the real program writes, in the worker container.

Uses: worker.jobs (secret_tool, code_secrets, code_upload, code_scan, build.keys), no database.
Used by: pytest.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from core.findings import Severity
from worker.jobs import code_scan, code_secrets, code_upload, secret_tool

FIX = Path(__file__).parent / "fixtures" / "code_scan"
REPO = "me/shop"
# What gitleaks was run with before Betterleaks: it must still get exactly this.
OLD_GIT = [
    "gitleaks", "git", "/r", "--report-format", "json",
    "--report-path", "-", "--redact", "--no-banner", "--log-level", "error",
]  # fmt: skip
OLD_DIR = ["gitleaks", "dir", *OLD_GIT[2:]]
NEVER = ("--config", "--unsafe-auto-load-config", "--validation-env-vars", "--validation-debug")


def _installed(monkeypatch: pytest.MonkeyPatch, *names: str) -> None:
    monkeypatch.delenv(secret_tool.ENV, raising=False)
    monkeypatch.setattr(
        secret_tool.shutil, "which", lambda exe: f"/usr/local/bin/{exe}" if exe in names else None
    )


def _report() -> list[dict[str, Any]]:
    report: list[dict[str, Any]] = json.loads((FIX / "betterleaks.json").read_text())
    return report


def test_betterleaks_runs_when_installed_and_gitleaks_only_without_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _installed(monkeypatch, "betterleaks", "gitleaks")
    assert secret_tool.name() == "betterleaks" and secret_tool.can_validate()
    _installed(monkeypatch, "gitleaks")
    assert secret_tool.name() == "gitleaks" and not secret_tool.can_validate()
    _installed(monkeypatch)  # neither: the scan says "betterleaks: not installed"
    assert secret_tool.name() == "betterleaks"
    # The owner can name the one to run, to compare them on the same repo.
    _installed(monkeypatch, "betterleaks", "gitleaks")
    monkeypatch.setenv(secret_tool.ENV, "gitleaks")
    assert secret_tool.name() == "gitleaks"
    monkeypatch.setenv(secret_tool.ENV, "something-else")
    assert secret_tool.name() == "betterleaks"


def test_gitleaks_gets_the_arguments_it_always_got(monkeypatch: pytest.MonkeyPatch) -> None:
    _installed(monkeypatch, "gitleaks")
    assert code_scan.gitleaks_cmd("/r") == OLD_GIT
    assert code_scan.gitleaks_cmd("/r", "aaa..bbb") == [*OLD_GIT, "--log-opts=aaa..bbb"]
    assert code_upload.gitleaks_dir_cmd("/r") == OLD_DIR
    # gitleaks can't ask a key's service: the switch adds nothing to its command.
    assert code_scan.gitleaks_cmd("/r", validate=True) == OLD_GIT
    assert code_upload.gitleaks_dir_cmd("/r", validate=True) == OLD_DIR


def test_betterleaks_takes_the_same_arguments(monkeypatch: pytest.MonkeyPatch) -> None:
    _installed(monkeypatch, "betterleaks")
    assert code_scan.gitleaks_cmd("/r") == ["betterleaks", *OLD_GIT[1:]]
    assert code_scan.gitleaks_cmd("/r", "aaa..bbb")[-1] == "--log-opts=aaa..bbb"
    assert code_upload.gitleaks_dir_cmd("/r") == ["betterleaks", *OLD_DIR[1:]]
    for cmd in (code_scan.gitleaks_cmd("/r"), code_upload.gitleaks_dir_cmd("/r")):
        assert "--redact" in cmd and "--validation" not in cmd
        assert not any(flag in cmd for flag in NEVER)


def test_a_kind_of_key_marked_expected_is_never_asked_about(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _installed(monkeypatch, "betterleaks")
    cmd = code_scan.gitleaks_cmd("/r", "a..b", validate=True)
    asking, plain = secret_tool.split_validation(cmd, {"aws-access-token", "bad id; rm -rf"})
    # The asking run leaves the decoy's rule out; the other run reads only that rule, unasked.
    assert asking[: len(cmd)] == cmd and asking[len(cmd) :] == [
        "--disable-rule",
        "aws-access-token",
    ]
    assert not any(a.startswith("--validation") for a in plain)
    assert plain[-2:] == ["--enable-rule", "aws-access-token"] and "--log-opts=a..b" in plain
    assert "--redact" in plain and "bad id; rm -rf" not in asking + plain
    # Nothing quiet, or no asking at all: one run, unchanged.
    assert secret_tool.split_validation(cmd, set()) == [cmd]
    unasked = code_scan.gitleaks_cmd("/r")
    assert secret_tool.split_validation(unasked, {"aws-access-token"}) == [unasked]
    one = [{"RuleID": "a", "ValidationStatus": "valid"}]
    two = [{"RuleID": "aws-access-token"}]
    merged = json.loads(secret_tool.merged([json.dumps(one), json.dumps(two), ""]))
    assert merged == one + two
    assert secret_tool.key_status(merged[1]) == secret_tool.NOT_CHECKED


def test_key_checks_add_the_capped_validation_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    _installed(monkeypatch, "betterleaks")
    for cmd in (
        code_scan.gitleaks_cmd("/r", validate=True),
        code_upload.gitleaks_dir_cmd("/r", validate=True),
    ):
        assert "--validation" in cmd and "--redact" in cmd
        for flag, value in (
            ("--validation-timeout", "10s"),
            ("--validation-workers", "4"),
            ("--validation-rps", "5"),
            ("--validation-max-requests", "25"),
        ):
            assert cmd[cmd.index(flag) + 1] == value
        # The repo never chooses the rules, the worker's environment is never read by a rule,
        # and no request details are written to the report.
        assert not any(flag in cmd for flag in NEVER)


def test_a_mobile_build_never_has_its_keys_tried(monkeypatch: pytest.MonkeyPatch) -> None:
    from worker.jobs.build import keys
    from worker.jobs.build.readable import Readable

    _installed(monkeypatch, "betterleaks")
    asked: list[list[str]] = []

    def fake(cmd: list[str], **_k: object) -> str:
        asked.append(cmd)
        return "[]"

    monkeypatch.setattr(code_scan, "run_tool", fake)
    keys.find(Readable(root=Path("/nowhere")))
    assert asked[0][:2] == ["betterleaks", "dir"] and "--validation" not in asked[0]


def test_a_services_answer_is_read_as_works_revoked_or_not_checked() -> None:
    said = {
        "valid": "works",
        "invalid": "revoked",
        "revoked": "revoked",
        "needs_validation": "not_checked",
        "unknown": "not_checked",
        "error": "not_checked",
        "": "not_checked",
    }
    for raw, status in said.items():
        assert secret_tool.key_status({"ValidationStatus": raw}) == status
    assert secret_tool.key_status({}) == "not_checked"  # a rule with no check of its own
    assert secret_tool.overall(["revoked", "works", "not_checked"]) == "works"
    assert secret_tool.overall(["not_checked", "revoked"]) == "revoked"
    assert secret_tool.overall(["not_checked"]) == "not_checked"
    assert secret_tool.overall([None, None]) is None
    note = secret_tool.checked_note(["works", "revoked", "revoked", "not_checked", None])
    assert note == "keys checked: 1 still works, 2 revoked, 1 not checked"
    assert secret_tool.checked_note([None]) == ""


def test_a_betterleaks_report_gives_the_findings_a_gitleaks_report_gave() -> None:
    old = json.loads((FIX / "gitleaks.json").read_text())
    (was,) = code_scan.gitleaks_findings(old, REPO)
    first, second, generic = code_scan.gitleaks_findings(_report(), REPO)
    assert first.model_dump() == was.model_dump()  # the same leak, the same finding
    assert second.location == "me/shop/scripts/seed.js#9d1f0c2ab37e:4"
    assert generic.check_id == "code.secret.generic-api-key" and generic.severity == "medium"
    # Nothing Betterleaks adds is kept: no status (key checks were off), no account details.
    stored = json.dumps([f.evidence for f in (first, second, generic)])
    for gone in ("key_status", "test-person", "test@example.com", "Attributes", "Validation"):
        assert gone not in stored


def test_with_key_checks_on_a_finding_says_what_the_service_answered() -> None:
    first, second, generic = code_scan.gitleaks_findings(_report(), REPO, checked=True)
    assert first.evidence["key_status"] == "works" and first.severity == Severity.critical
    assert "It still works" in first.summary
    assert second.evidence["key_status"] == "revoked" and "did not accept it" in second.summary
    # A rule with no check of its own was not checked, and is rated as before.
    assert generic.evidence["key_status"] == "not_checked" and generic.severity == Severity.medium
    assert generic.summary == code_scan.gitleaks_findings(_report(), REPO)[2].summary
    # Only the status is kept, never what the service said about the account.
    stored = json.dumps([f.model_dump(mode="json") for f in (first, second, generic)])
    for gone in ("test-person", "Test Person", "workflow", "Unauthorized", "test@example.com"):
        assert gone not in stored


def test_a_key_that_still_works_is_critical_whatever_the_rule_or_file() -> None:
    report = _report()
    report[2]["ValidationStatus"] = "valid"  # the generic rule, capped at medium otherwise
    report[2]["File"] = "docs/setup.md"  # and lower still in documentation
    *_, generic = code_scan.gitleaks_findings(report, REPO, [False] * 3, checked=True)
    assert generic.severity == Severity.critical and generic.evidence["key_status"] == "works"
    # Only in the history, with the key refused: nothing is raised or lowered.
    report[2]["ValidationStatus"] = "invalid"
    *_, refused = code_scan.gitleaks_findings(report, REPO, [False] * 3, checked=True)
    unchecked = code_scan.gitleaks_findings(report, REPO, [False] * 3)[2]
    assert refused.severity == unchecked.severity and refused.evidence["key_status"] == "revoked"


def test_one_key_in_several_places_takes_the_worst_answer() -> None:
    report = _report()[:2]
    ids = ["1111aaaa2222bbbb"] * 2
    (f,) = code_secrets.gitleaks_findings(report, REPO, [False, False], None, ids, checked=True)
    assert f.evidence["key_status"] == "works" and f.severity == Severity.critical
    assert f.evidence["places_count"] == 2
    # The places keep the shape they had: the status is the finding's, not a place's.
    assert all("key_status" not in place for place in f.evidence["places"])
    (plain,) = code_secrets.gitleaks_findings(report, REPO, [False, False], None, ids)
    assert f.evidence["places"] == plain.evidence["places"] and "key_status" not in plain.evidence


def test_an_uploads_key_carries_the_answer_too(tmp_path: Path) -> None:
    token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    (tmp_path / "config.js").write_text(f'// x\nconst t = "{token}";\n', encoding="utf-8")
    leak = {
        "RuleID": "github-pat",
        "File": str(tmp_path / "config.js"),
        "StartLine": 2,
        "EndLine": 2,
        "Match": "REDACTED",
        "ValidationStatus": "valid",
        "ValidationMeta": {"username": "test-person"},
    }
    (plain,) = code_upload.secret_findings([leak], "upload", tmp_path)
    (asked,) = code_upload.secret_findings([leak], "upload", tmp_path, checked=True)
    assert "key_status" not in plain.evidence
    assert asked.evidence == {**plain.evidence, "key_status": "works"}
    assert asked.location == plain.location and asked.severity == Severity.critical
    assert asked.summary == plain.summary + code_secrets.STATUS_TEXT["works"]
    dumped = asked.model_dump_json()
    assert token not in dumped and "test-person" not in dumped
    # A generic match in an upload is medium; one whose service accepted it is critical.
    (tmp_path / "settings.py").write_text(
        'API_KEY = "kq93hd7Lp0Zx84mNbv21Qw6T"\n', encoding="utf-8"
    )
    generic = {
        "RuleID": "generic-api-key",
        "File": str(tmp_path / "settings.py"),
        "StartLine": 1,
        "EndLine": 1,
        "Match": 'API_KEY = "REDACTED"',
    }
    found = code_upload.secret_findings([generic], "upload", tmp_path, checked=True)
    for f in found:  # triage may leave a generic match out; one it keeps was not checked
        assert f.evidence["key_status"] == "not_checked" and f.severity == Severity.medium
