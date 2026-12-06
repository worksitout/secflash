"""zizmor's results judged against the workflow's own text, three audits. dangerous-triggers: a
labeler, a welcome comment, a title check and a re-run by label never touch the pull request's
code, so they are left out; one that starts a workflow we can't read stays at plausible.
adhoc-packages: installing the project's own locked packages is not an ad-hoc package.
template-injection: expanding secrets, variables and the workflow's own constants is not an
injection. Each has its twin that must still be reported. Sample shapes written here.

Uses: worker.jobs.code_workflows, worker.jobs.code_workflow_read, core.confidence.
Used by: `pytest`.
"""

import pytest

from core.confidence import PLAUSIBLE, STRONG, assess
from core.findings import Severity
from worker.jobs import code_workflow_read as read
from worker.jobs import code_workflows as cw

REPO, SHA = "me/shop", "a" * 40
FILE = ".github/workflows/bot.yml"
HEAD = "name: bot\non:\n  pull_request_target:\n    types: [opened, labeled]\njobs:\n"
JOB = "  bot:\n    runs-on: ubuntu-latest\n    steps:\n"
LABELER = (
    HEAD
    + JOB
    + (
        "      - uses: actions/labeler@v5\n"
        "        with:\n"
        '          repo-token: "${{ secrets.GITHUB_TOKEN }}"\n'
    )
)
WELCOME = (
    HEAD
    + JOB
    + (
        "      - uses: actions/github-script@v7\n"
        "        with:\n"
        "          github-token: ${{ secrets.GITHUB_TOKEN }}\n"
        "          script: |\n"
        "            const pr = context.payload.pull_request;\n"
        "            await github.rest.issues.createComment({ body: 'hi' });\n"
    )
)
TITLE_CHECK = (
    HEAD
    + JOB
    + (
        "      - uses: someone/title-check@v5\n"
        "        id: lint\n"
        "        env:\n"
        "          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n"
        "      - uses: someone/sticky-comment@v2\n"
        "        if: always() && (steps.lint.outputs.error_message != null)\n"
        "        with:\n"
        "          message: ${{ steps.lint.outputs.error_message }}\n"
    )
)
# Re-running an earlier run keeps that run's own trigger and rights.
RERUN = HEAD + (
    "  bot:\n"
    "    if: github.event.label.name == 'run-ci'\n"
    "    runs-on: ubuntu-latest\n"
    "    steps:\n"
    "      - uses: actions/github-script@v7\n"
    "        with:\n"
    "          script: |\n"
    "            const run = await find(context.payload.pull_request.head.sha);\n"
    "            await github.rest.actions.reRunWorkflow({ run_id: run.id });\n"
)
NUMBER = (
    HEAD + JOB + "      - run: gh pr edit ${{ github.event.pull_request.number }} --add-label x\n"
)


def _hit(audit: str, line: int, severity: str = "high", file: str = FILE) -> cw.Hit:
    return cw.Hit(audit, "what zizmor says", file, line, severity, "high")


def _trigger(text: str, **others: str) -> tuple[list[cw.Hit], dict[str, int]]:
    return cw.judge([_hit(cw.TRIGGER, 3)], {FILE: text, **others})


# --- dangerous-triggers ------------------------------------------------------------------------


@pytest.mark.parametrize("text", [LABELER, WELCOME, TITLE_CHECK, RERUN, NUMBER])
def test_a_workflow_that_never_touches_the_pull_request_is_left_out(text: str) -> None:
    kept, left_out = _trigger(text)
    assert kept == [] and left_out == {cw.NO_PR_CODE: 1}


@pytest.mark.parametrize(
    "step",
    [
        "      - uses: actions/checkout@v4\n",
        "      - run: gh pr checkout ${{ github.event.pull_request.number }}\n",
        "      - run: echo '${{ github.event.pull_request.title }}'\n",
        "      - run: git log ${{ github.head_ref }}\n",
        "      - run: ./ci.sh ${{ steps.lint.outputs.name }}\n",  # can't be traced into a command
        "      - uses: actions/github-script@v7\n        with:\n"
        "          script: console.log('${{ github.event.comment.body }}')\n",
        "      - uses: someone/notify@v1\n        with:\n"
        "          text: ${{ github.event.issue.title }}\n",
        "      - uses: actions/download-artifact@v4\n",
        "      - uses: ./.github/actions/setup\n",
        '      - run: echo "$TITLE"\n        env:\n          TITLE: x\n'
        "      - run: echo ${{ env.TITLE }}\n        env:\n"
        "          TITLE: ${{ github.event.pull_request.title }}\n",
    ],
)
def test_a_workflow_that_uses_the_pull_requests_code_or_text_stays(step: str) -> None:
    """The dangerous twins: same trigger, same bot, one more step."""
    kept, left_out = _trigger(LABELER + step)
    assert left_out == {}
    (f,) = cw.to_findings(kept, REPO, SHA)
    assert f.severity == Severity.medium and "hands_off" not in f.evidence
    assert assess(f.check_id, f.severity, f.evidence).level == STRONG


CALLER = HEAD + "  ci:\n    uses: ./.github/workflows/build.yml\n    secrets: inherit\n"
CALLED_QUIET = "on:\n  workflow_call:\njobs:\n" + JOB + "      - run: echo done\n"
CALLED_LOUD = "on:\n  workflow_call:\njobs:\n" + JOB + "      - uses: actions/checkout@v4\n"
BUILD = ".github/workflows/build.yml"


def test_a_called_workflow_of_the_same_repo_is_read_one_hop() -> None:
    kept, left_out = _trigger(CALLER, **{BUILD: CALLED_QUIET})
    assert kept == [] and left_out == {cw.NO_PR_CODE: 1}
    # The twin: the called workflow checks out code.
    kept, left_out = _trigger(CALLER, **{BUILD: CALLED_LOUD})
    (f,) = cw.to_findings(kept, REPO, SHA)
    assert left_out == {} and "hands_off" not in f.evidence
    assert assess(f.check_id, f.severity, f.evidence).level == STRONG


@pytest.mark.parametrize(
    ("text", "others"),
    [
        (CALLER, {}),  # the called file is not there
        (HEAD + "  ci:\n    uses: other/repo/.github/workflows/build.yml@v1\n", {}),
        (CALLER, {BUILD: CALLER}),  # two hops
        (LABELER + "      - run: gh workflow run deploy.yml\n", {}),
        (
            LABELER + "      - uses: actions/github-script@v7\n        with:\n"
            "          script: await github.rest.actions.createWorkflowDispatch({})\n",
            {},
        ),
        (LABELER + "      - uses: someone/repository-dispatch@v3\n", {}),
    ],
)
def test_a_workflow_that_starts_one_we_cannot_read_stays_at_plausible(
    text: str, others: dict[str, str]
) -> None:
    kept, left_out = _trigger(text, **others)
    assert left_out == {}
    (f,) = cw.to_findings(kept, REPO, SHA)
    assert f.severity == Severity.medium and f.evidence["hands_off"] is True
    assert "was not read" in (f.summary or "")
    got = assess(f.check_id, f.severity, f.evidence)
    assert got.level == PLAUSIBLE
    assert got.reason == f"{FILE} starts another workflow, and that one was not read."
    assert got.hint


def test_a_workflow_that_cannot_be_read_as_yaml_is_kept_as_it_was() -> None:
    kept, left_out = _trigger("on: [pull_request_target\njobs: {")
    assert len(kept) == 1 and left_out == {} and not kept[0].hands_off


# --- template-injection ------------------------------------------------------------------------

CRON = """name: nightly
on:
  schedule:
    - cron: "0 3 * * *"
env:
  REGION: eu
jobs:
  ping:
    env:
      APP_URL: ${{ vars.APP_URL }}
      CRON_KEY: ${{ secrets.CRON_KEY }}
      BRANCH: ${{ github.head_ref }}
    runs-on: ubuntu-latest
    steps:
      - run: |
          curl ${{ env.APP_URL }}/api/cron/${{ env.REGION }} \\
            -H 'authorization: ${{ env.CRON_KEY }}' \\
            -sSf
      - run: echo ${{ github.sha }} ${{ runner.os }} ${{ github.repository }}
      - run: echo ${{ env.BRANCH }}
      - run: echo ${{ github.event.pull_request.title }}
      - run: echo ${{ inputs.name }} ${{ steps.a.outputs.b }}
      - run: echo ${{ env.NOT_SET_HERE }} ${{ toJSON(github) }} ${{ secrets['x'] }}
      - run: echo ${{ secrets.A }} ${{ github.event.issue.title }}
"""


def test_expanding_secrets_and_the_workflows_own_constants_is_not_an_injection() -> None:
    hits = [_hit(cw.INJECTION, n, "low") for n in (16, 17, 19)]
    kept, left_out = cw.judge(hits, {FILE: CRON})
    assert kept == [] and left_out == {cw.OWN_VALUES: 3}


@pytest.mark.parametrize("line", [20, 21, 22, 23, 24])
def test_expanding_anything_an_outsider_controls_or_we_cannot_trace_stays(line: int) -> None:
    """The dangerous twins: a branch name behind an env name, event text, inputs and step
    outputs, an env name the file never sets, a whole context, one risky value among safe ones."""
    kept, left_out = cw.judge([_hit(cw.INJECTION, line)], {FILE: CRON})
    assert len(kept) == 1 and left_out == {}
    (f,) = cw.to_findings(kept, REPO, SHA)
    assert f.severity == Severity.medium


def test_a_result_on_the_run_line_is_judged_by_every_expression_of_its_step() -> None:
    step = cw.Hit(cw.INJECTION, "x", FILE, 15, "low", "high", rows=(15, 16, 17, 18))
    assert cw.judge([step], {FILE: CRON})[1] == {cw.OWN_VALUES: 1}
    mixed = cw.Hit(cw.INJECTION, "x", FILE, 15, "low", "high", rows=(15, 16, 17, 18, 21))
    assert cw.judge([mixed], {FILE: CRON})[0] == [mixed]
    none = cw.Hit(cw.INJECTION, "x", FILE, 15, "low", "high", rows=(15,))
    assert cw.judge([none], {FILE: CRON})[0] == [none]  # no expression found: nothing to clear


def test_an_env_name_a_step_can_change_at_run_time_is_not_a_constant() -> None:
    text = CRON + '      - run: echo "APP_URL=$(cat pr.txt)" >> $GITHUB_ENV\n'
    kept, _ = cw.judge([_hit(cw.INJECTION, 16, "low")], {FILE: text})
    assert len(kept) == 1
    # Secrets and variables need no env name: still left out.
    assert cw.judge([_hit(cw.INJECTION, 19, "low")], {FILE: text})[1] == {cw.OWN_VALUES: 1}


@pytest.mark.parametrize(
    ("expr", "kind"),
    [
        ("secrets.TOKEN", read.SAFE),
        ("vars.URL || 'https://example.com'", read.SAFE),
        ("format('{0}-{1}', github.run_id, github.run_attempt)", read.SAFE),
        ("github.event.pull_request.number", read.SAFE),
        ("github.event.pull_request.head.sha", read.SAFE),
        ("github.event.pull_request.head.ref", read.OUTSIDER),
        ("github.event.comment.body", read.OUTSIDER),
        ("github.event.workflow_run.head_branch", read.OUTSIDER),
        ("github.head_ref", read.OUTSIDER),
        ("github.ref_name", read.UNTRACED),
        ("inputs.version", read.UNTRACED),
        ("matrix.os", read.UNTRACED),
        ("needs.build.outputs.tag", read.UNTRACED),
        ("env.X", read.UNTRACED),
        ("github", read.UNTRACED),
        ("toJSON(secrets)", read.UNTRACED),
    ],
)
def test_what_an_expression_reads(expr: str, kind: str) -> None:
    assert read.expression_kind(expr, {}) == kind


# --- adhoc-packages ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "      - run: npm install --prefix ./tracker",
        "        run: npm install --prefix assets",
        "      - run: npm ci",
        "      - run: npm --prefix ./e2e ci",
        "      - run: npm i",
        "      - run: yarn",
        "      - run: yarn install --frozen-lockfile",
        "      - run: pnpm install --frozen-lockfile",
        "      - run: pip install -r requirements.txt",
        "      - run: python -m pip install -r requirements.txt -r dev.txt",
        "      - run: pip install -e .",
        "      - run: pip install .[dev]",
        "      - run: mix deps.get --only $MIX_ENV",
        "      - run: bundle install --jobs 4",
        "      - run: cd web && npm ci && npm run build",
    ],
)
def test_installing_the_projects_own_packages_is_not_an_adhoc_package(line: str) -> None:
    text = "jobs:\n" + line + "\n"
    kept, left_out = cw.judge([_hit(cw.PACKAGES, 2, "low")], {FILE: text})
    assert kept == [] and left_out == {cw.OWN_PACKAGES: 1}


@pytest.mark.parametrize(
    "line",
    [
        "      - run: npm install -g cross-env",
        "      - run: npm install --prefix ./tracker left-pad",
        "      - run: npm ci && npx some-tool",
        "      - run: npx playwright install --with-deps chromium",
        "      - run: yarn add left-pad",
        "      - run: pnpm dlx some-tool",
        "      - run: pip install build twine",
        "      - run: pip install -r requirements.txt build",
        "      - run: pip install --upgrade pip",
        "      - run: pip install -e git+https://example.com/x.git#egg=x",
        "      - run: pip install $PACKAGE",
        "      - run: npm run build",  # not an install at all: nothing to clear
        "      - run: |",
    ],
)
def test_a_package_named_without_a_version_stays(line: str) -> None:
    """The dangerous twins."""
    text = "jobs:\n" + line + "\n"
    kept, left_out = cw.judge([_hit(cw.PACKAGES, 2, "low")], {FILE: text})
    assert len(kept) == 1 and left_out == {}
