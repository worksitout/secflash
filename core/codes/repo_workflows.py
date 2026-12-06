"""SF-SEC codes for CI pipeline files (800), with our preset text. zizmor's audits of GitHub
workflows are filed into a handful of kinds, each code matching its audits' check_ids, so a report
reads "action not pinned", not forty tool names; an audit not filed yet lands on SF-SEC-899 with
zizmor's own words. poutine's rules on GitLab CI, Azure Pipelines and Tekton files are 808 to 811,
and 898 for a rule not filed yet.
Uses: core.codes.model. Used by: core.codes, worker.jobs.code_workflows,
worker.jobs.code_pipelines.
"""

from core.codes.model import Code, Preset, Snippet

PREFIX = "code.workflow."
PIPELINE_PREFIX = "code.pipeline."
POUTINE_RULES = ("poutine: rules", "https://boostsecurityio.github.io/poutine/")
GITLAB_SECURITY = (
    "GitLab: Pipeline security",
    "https://docs.gitlab.com/ci/pipeline_security/",
)
GITHUB_HARDENING = (
    "GitHub: Security hardening for GitHub Actions",
    "https://docs.github.com/en/actions/security-for-github-actions/security-guides/"
    "security-hardening-for-github-actions",
)
ZIZMOR_AUDITS = ("zizmor: audit rules", "https://docs.zizmor.sh/audits/")
S = ("code_scan",)


def _ids(*audits: str) -> tuple[str, ...]:
    return tuple(PREFIX + a for a in audits)


# Their passes come from a run that really read workflow files (worker.jobs.code_workflows), not
# from `passed` here: a repo without zizmor, or without workflows, passed nothing.
REPO_WORKFLOWS: list[Code] = [
    # 800 GitHub workflows
    Code(
        "SF-SEC-801",
        "Workflow runs untrusted text as code",
        _ids("template-injection", "github-env", "insecure-commands", "obfuscation"),
        attack=("T1677",),
        sources=S,
        preset=Preset(
            why="Text someone else can write, like an issue title or a branch name, ends up inside "
            "a script the workflow runs. A crafted title can run their commands with your "
            "workflow's token and secrets.",
            steps=(
                "Pass the value through env: and use the shell variable, never ${{ }} inside run:.",
                "Don't write outside input to GITHUB_ENV or GITHUB_PATH.",
            ),
            snippet=Snippet(
                "GitHub Actions",
                '- env:\n    TITLE: ${{ github.event.issue.title }}\n  run: echo "$TITLE"',
            ),
            refs=(GITHUB_HARDENING, ZIZMOR_AUDITS),
        ),
        owasp=("A05",),
        cwe=(94,),
    ),
    Code(
        "SF-SEC-802",
        "Workflow runs on a risky trigger",
        _ids("dangerous-triggers"),
        attack=("T1677",),
        sources=S,
        preset=Preset(
            why="pull_request_target and workflow_run run with your repo's secrets on events "
            "strangers can cause. If such a workflow checks out or runs their code, they get "
            "those secrets.",
            steps=(
                "Use pull_request instead unless the workflow truly needs the secrets.",
                "If it does, never check out or run the pull request's code in it.",
            ),
            false_alarm="A workflow that only labels or comments and never touches the pull "
            "request's code can be safe on this trigger.",
            refs=(GITHUB_HARDENING, ZIZMOR_AUDITS),
        ),
        owasp=("A01",),
        cwe=(863,),
    ),
    Code(
        "SF-SEC-803",
        "Workflow check can be bypassed",
        _ids("bot-conditions", "unsound-condition", "unsound-contains", "unsound-ternary"),
        sources=S,
        preset=Preset(
            why="An if: that guards a step doesn't hold the way it reads: it is always true, or "
            "someone can pass it by choosing a name. The step then runs when you meant it not to.",
            steps=(
                "Read the condition on the lines in the evidence.",
                "Compare exact values, and check who triggered the run with github.actor_id, "
                "not a name a person can pick.",
            ),
            refs=(ZIZMOR_AUDITS,),
        ),
        owasp=("A01",),
        cwe=(863,),
    ),
    Code(
        "SF-SEC-804",
        "Workflow has more access than it needs",
        _ids(
            "excessive-permissions",
            "undocumented-permissions",
            "overprovisioned-secrets",
            "secrets-inherit",
            "secrets-outside-env",
            "github-app",
        ),
        sources=S,
        preset=Preset(
            why="Every step in the job gets this access, third-party actions included. If one of "
            "them goes bad, it can do all of it: push code, publish releases or read every "
            "secret.",
            steps=(
                "Set permissions: {} at the top of the workflow and grant each job only what it "
                "uses.",
                "Pass secrets one by one, not with secrets: inherit or toJSON(secrets).",
            ),
            snippet=Snippet(
                "GitHub Actions",
                "permissions: {}\njobs:\n  test:\n    permissions:\n      contents: read",
            ),
            refs=(GITHUB_HARDENING, ZIZMOR_AUDITS),
        ),
        owasp=("A01",),
        cwe=(250,),
    ),
    Code(
        "SF-SEC-805",
        "Workflow can leak a credential",
        _ids("artipacked", "unredacted-secrets", "hardcoded-container-credentials"),
        attack=("T1552",),
        sources=S,
        preset=Preset(
            why="A credential sits where it can get out: written in the workflow file, left in "
            "the checkout for a later step or artifact to pick up, or printed past GitHub's "
            "masking.",
            steps=(
                "Move any password in the file to an encrypted secret, and change it: it is in "
                "the git history.",
                "Add persist-credentials: false to actions/checkout unless a later step pushes.",
            ),
            snippet=Snippet(
                "GitHub Actions",
                "- uses: actions/checkout@<full commit hash>\n  with:\n"
                "    persist-credentials: false",
            ),
            refs=(GITHUB_HARDENING, ZIZMOR_AUDITS),
        ),
        owasp=("A07",),
        cwe=(522,),
    ),
    Code(
        "SF-SEC-806",
        "Action or tool not pinned",
        _ids(
            "unpinned-uses",
            "unpinned-images",
            "unpinned-tools",
            "ref-version-mismatch",
            "typosquat-uses",
            "archived-uses",
            "adhoc-packages",
        ),
        sources=S,
        preset=Preset(
            why="A tag like @v4 can be moved. If that action's repo is hacked, your next run "
            "takes the attacker's code, with your token and secrets. That has happened to "
            "popular actions.",
            steps=(
                "Pin each action to its full commit hash, with the version in a comment.",
                "Let Dependabot or Renovate keep the hashes up to date.",
            ),
            snippet=Snippet(
                "GitHub Actions",
                "- uses: actions/checkout@<full commit hash> # v4.2.2",
            ),
            refs=(GITHUB_HARDENING, ZIZMOR_AUDITS),
        ),
        attack=("T1195.001",),
        owasp=("A03",),
        cwe=(829,),
    ),
    Code(
        "SF-SEC-807",
        "Build cache can be poisoned",
        _ids("cache-poisoning"),
        attack=("T1677",),
        sources=S,
        preset=Preset(
            why="A release workflow restores a cache that other, less trusted runs can write to. "
            "Whoever gets something into that cache gets it into what you publish.",
            steps=(
                "Turn caching off in workflows that build releases or publish packages.",
                "Build releases from a clean checkout.",
            ),
            refs=(GITHUB_HARDENING, ZIZMOR_AUDITS),
        ),
        owasp=("A08",),
    ),
    Code("SF-SEC-899", "Other workflow finding", (PREFIX,), sources=S, catch_all=True),
    # 808 to 811, 898: GitLab CI, Azure Pipelines and Tekton files read by poutine
    # (worker.jobs.code_pipelines). GitHub workflows stay zizmor's (801 to 807).
    Code(
        "SF-SEC-808",
        "Pipeline runs untrusted text as code",
        (PIPELINE_PREFIX + "injection",),
        attack=("T1677",),
        sources=S,
        preset=Preset(
            why="Text someone outside can write, like a merge request title or a branch name, is "
            "pasted into a script the pipeline runs. A crafted title can run their commands "
            "with the pipeline's access and secrets.",
            steps=(
                "Pass the value to the script as an environment variable and quote it, instead "
                "of pasting it into the script text.",
                "Never build a command from a title, branch name or commit message.",
            ),
            snippet=Snippet(
                "Azure Pipelines",
                '- script: echo "$BRANCH"\n  env:\n    BRANCH: $(System.PullRequest.SourceBranch)',
            ),
            refs=(POUTINE_RULES, GITLAB_SECURITY),
        ),
        owasp=("A05",),
        cwe=(94,),
    ),
    Code(
        "SF-SEC-809",
        "Pipeline runs outside code with its secrets",
        (PIPELINE_PREFIX + "untrusted_checkout_exec",),
        attack=("T1677",),
        sources=S,
        preset=Preset(
            why="The pipeline runs on pull requests from anyone and then runs a build tool "
            "(npm, pip, make, a shell script) on their code. The build files are theirs too, so "
            "they can make the build tool run any command with the pipeline's secrets.",
            steps=(
                "Don't give secrets or deploy rights to pipelines that build outside pull "
                "requests.",
                "Require a maintainer's approval before a pipeline runs for an outside "
                "contributor.",
            ),
            refs=(POUTINE_RULES, GITLAB_SECURITY),
        ),
        owasp=("A08",),
        cwe=(829,),
    ),
    Code(
        "SF-SEC-810",
        "Pipeline debug logging is on",
        (PIPELINE_PREFIX + "debug_enabled",),
        sources=S,
        preset=Preset(
            why="Debug logging writes every variable and command to the job log, and some of "
            "them can hold secrets. Anyone who can read the logs can then read those secrets.",
            steps=(
                "Remove CI_DEBUG_TRACE or CI_DEBUG_SERVICES (GitLab) or system.debug (Azure) "
                "from the pipeline file.",
                "Turn debug logging on for one run only, when you need it, and delete the log "
                "afterwards.",
            ),
            refs=(POUTINE_RULES,),
        ),
        owasp=("A02",),
        cwe=(532,),
    ),
    Code(
        "SF-SEC-811",
        "Pipeline runs a downloaded script unchecked",
        (PIPELINE_PREFIX + "unverified_script_exec",),
        attack=("T1195.001",),
        sources=S,
        preset=Preset(
            why="The pipeline downloads a script and runs it straight away (curl ... | bash). If "
            "that address is ever taken over or changed, the new script runs in your pipeline "
            "with its secrets.",
            steps=(
                "Download a fixed version, check its checksum, then run it.",
                "Better: install the tool from a package manager with a pinned version.",
            ),
            snippet=Snippet(
                "Shell",
                "curl -fsSLo install.sh https://example.com/install.sh\n"
                'echo "<sha256>  install.sh" | sha256sum -c -\nsh install.sh',
            ),
            refs=(POUTINE_RULES,),
        ),
        owasp=("A03",),
        cwe=(494,),
    ),
    Code("SF-SEC-898", "Other pipeline finding", (PIPELINE_PREFIX,), sources=S, catch_all=True),
]
