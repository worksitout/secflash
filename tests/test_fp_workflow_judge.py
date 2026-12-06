"""zizmor's results read against the workflow's own lines: one the maintainer marked
`# zizmor: ignore[audit]` is left out and counted, a package installed with an exact version is
not "unpinned", and a risky trigger in a workflow that checks out no code and expands no
outsider's text is left out (more in test_fp_setup_workflows.py). The twins that must stay: a
risky trigger that does check out code, an install with no version, an ignore comment for
another audit. Also the login-route rule: a route behind a session that takes nothing from the
request is not a login route.

Uses: worker.jobs.code_workflows, worker.jobs.code_rules. Used by: `pytest`.
"""

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from core.findings import Severity
from worker.jobs import code_rules
from worker.jobs import code_workflows as cw

REPO, SHA = "me/shop", "a" * 40


def test_style_advice_is_not_a_finding() -> None:
    text = "jobs:\n  lint:\n    uses: ./.github/workflows/lint.yml\n"
    file = ".github/workflows/all.yml"
    style = cw.Hit("self-repository", "use the dedicated syntax", file, 3, "low", "high")
    real = cw.Hit("unpinned-uses", "unpinned action", file, 3, "high", "high")
    kept, left_out = cw.judge([style, real], {file: text})
    assert kept == [real]
    assert left_out == {cw.STYLE_REASON: 1}


HASH = "3a2844b7e9c422d3c10d287c895573f7108da1b3"
FIX = Path(__file__).parent / "fixtures" / "code_scan" / "zizmor.json"

# A labelling workflow: risky trigger, no checkout, the one action pinned by hash.
QUIET = f"""name: label
on:
  pull_request_target:
    types: [opened]
permissions: {{}}
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/github-script@{HASH} # v9
"""
# The same trigger, and the pull request's code is checked out and run.
LOUD = f"""name: test
on:
  pull_request_target:
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{HASH}
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}
      - run: npm test
"""
IGNORED = f"""name: guard
on: # zizmor: ignore[dangerous-triggers] no PR code is checked out or run
  pull_request_target:
jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{HASH}
      - name: Tools
        run: | # zizmor: ignore[adhoc-packages]
          npm install npm -g
      - run: npm install -g cross-env@7.0.3
      - run: npm install -g cross-env
      - run: pip install build==1.2.2 twine==5.1.1
      - run: npm install -g typescript # zizmor: ignore[unpinned-uses]
"""
FILE = ".github/workflows/ci.yml"


def _hit(audit: str, line: int, severity: str = "high") -> cw.Hit:
    return cw.Hit(audit, "what zizmor says", FILE, line, severity, "high")


def _judge(text: str, *hits: cw.Hit) -> tuple[list[cw.Hit], dict[str, int]]:
    return cw.judge(list(hits), {FILE: text})


@pytest.mark.parametrize("text", [QUIET, QUIET.replace(f"@{HASH}", "@v9")])
def test_a_risky_trigger_that_never_touches_the_pull_request_is_left_out(text: str) -> None:
    """No checkout and no outsider's text: the safe use of the trigger. An action pinned by tag
    only is its own finding (unpinned-uses), not this one."""
    kept, left_out = _judge(text, _hit(cw.TRIGGER, 3))
    assert kept == [] and left_out == {cw.NO_PR_CODE: 1}


@pytest.mark.parametrize(
    "text",
    [
        LOUD,  # checks out the pull request's code
        QUIET + "      - run: git fetch origin pull/1/head && git checkout FETCH_HEAD\n",
        QUIET + "      - uses: ./.github/actions/setup\n",  # a local action needs a checkout
    ],
)
def test_a_risky_trigger_that_can_run_other_code_stays_medium(text: str) -> None:
    """The dangerous twin."""
    kept, _ = _judge(text, _hit(cw.TRIGGER, 3))
    (f,) = cw.to_findings(kept, REPO, SHA)
    assert f.severity == Severity.medium and "hands_off" not in f.evidence
    assert f.check_id == "code.workflow.dangerous-triggers"
    assert f.location == f"{REPO}/{FILE}#dangerous-triggers"  # the same row as before


def test_only_the_trigger_audit_is_left_out() -> None:
    kept, _ = _judge(QUIET, _hit("excessive-permissions", 5), _hit("template-injection", 10))
    assert {f.severity for f in cw.to_findings(kept, REPO, SHA)} == {Severity.medium}


def test_the_maintainers_ignore_comment_is_honoured_and_counted() -> None:
    kept, left_out = _judge(
        IGNORED,
        _hit(cw.TRIGGER, 3),  # the comment is on `on:`, the key the trigger sits under
        _hit(cw.PACKAGES, 11, "low"),  # the comment is on `run: |` above the command
        _hit(cw.PACKAGES, 12, "low"),  # an exact version: not unpinned at all
        _hit(cw.PACKAGES, 13, "low"),  # no version: stays
        _hit(cw.PACKAGES, 14, "low"),  # every package has an exact version
        _hit(cw.PACKAGES, 15, "low"),  # an ignore comment for another audit: stays
        _hit("unpinned-uses", 8),  # no comment for this one: stays
    )
    assert [(h.audit, h.line) for h in kept] == [
        (cw.PACKAGES, 13),
        (cw.PACKAGES, 15),
        ("unpinned-uses", 8),
    ]
    assert left_out == {"marked ignore in the file": 2, "installed with an exact version": 2}


def test_zizmors_own_ignored_flag_counts_and_a_missing_file_changes_nothing() -> None:
    hits = cw.parse(FIX.read_text(encoding="utf-8"))
    # The sample's first unpinned line carries `# zizmor: ignore[unpinned-uses]`: zizmor still
    # reports it (--no-ignores) and flags it, so we can count it instead of losing it.
    marked = [h for h in hits if h.ignored]
    assert [(h.audit, h.line) for h in marked] == [("unpinned-uses", 9)]
    kept, left_out = cw.judge(hits, {})
    assert left_out == {"marked ignore in the file": 1}
    assert 9 not in {h.line for h in kept if h.audit == "unpinned-uses"}
    assert len(kept) == len(hits) - 1  # nothing else is touched without the file's text


def test_a_scan_with_only_ignored_results_reports_nothing_and_passes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = {
        "ident": "dangerous-triggers",
        "desc": "use of fundamentally insecure workflow trigger",
        "determinations": {"severity": "High", "confidence": "Medium"},
        "locations": [
            {
                "symbolic": {"kind": "Primary", "key": {"Local": {"verbatim_path": FILE}}},
                "concrete": {"location": {"start_point": {"row": 2}, "end_point": {"row": 2}}},
            }
        ],
    }

    def run(cmd: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 0, json.dumps([item]), "")

    monkeypatch.setattr(cw.shutil, "which", lambda name: f"/x/{name}" if name == cw.TOOL else None)
    monkeypatch.setattr(cw.subprocess, "run", run)
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / FILE).write_text(IGNORED, encoding="utf-8")
    work = tmp_path / "work"
    work.mkdir()
    out = cw.scan(tmp_path, REPO, SHA, work)
    assert out.ran and out.findings == []  # no issue, and no "nothing risky found" either
    assert out.status == "ran: 1 files, 0 found; left out: 1 marked ignore in the file"
    # An old issue for it is closed by the scan's normal "not seen any more" path.
    assert not out.keep_open("code.workflow.dangerous-triggers", {"file": FILE})


# --- the login-route rule ---------------------------------------------------------------------

SETUP = """import { parseRequest } from '@/lib/request';
export async function POST(request: Request) {
  const { auth, error } = await parseRequest(request, null, { allowTwoFactorSetup: true });
  if (error) return error();
  const secret = generateTotpSecret();
  await save(auth.user.id, secret);
  return json({ code: 'ok', manualKey: secret });
}
"""
LOGIN = """import { parseRequest } from '@/lib/request';
export async function POST(request: Request) {
  const { body, error } = await parseRequest(request, schema, { skipAuth: true });
  const { username, password } = body;
  if (!checkPassword(password, username)) return unauthorized();
  return json({ token: createToken(username) });
}
"""
VERIFY = """export async function POST(request: Request) {
  const { auth } = await parseRequest(request);
  const { code } = await request.json();
  return json({ ok: verifyTotp(auth.user.id, code) });
}
"""


def _rate_limit_files(root: Path, files: dict[str, str]) -> set[str]:
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    found = code_rules.scan(root, REPO, SHA, [], []).findings
    return {f.evidence["file"] for f in found if f.check_id == "code.rule.no_rate_limit"}


def test_a_route_behind_a_session_that_takes_no_credential_is_not_a_login_route(
    tmp_path: Path,
) -> None:
    files = {
        "src/app/api/2fa/setup/initiate/route.ts": SETUP,
        "src/app/api/auth/login/route.ts": LOGIN,
        "src/app/api/2fa/verify/route.ts": VERIFY,
    }
    # The twins: the login itself and a code check behind a session are still reported.
    assert _rate_limit_files(tmp_path, files) == {
        "src/app/api/auth/login/route.ts",
        "src/app/api/2fa/verify/route.ts",
    }
