"""SF codes for the GitHub repo settings check (SF-CLD-601 to 606), with our preset text: default
branch not protected, Dependabot alerts or security updates off, secret scanning or push
protection off, and no code scanning.
Uses: core.codes.model, core.codes.cloud (shared labels). Used by: core.codes.
"""

from core.codes.cloud import MISCONFIG
from core.codes.model import Code, Preset

SUPPLY_CHAIN = ("A03",)  # OWASP Top 10:2025 Software Supply Chain Failures
BRANCH_REF = (
    "GitHub: protected branches",
    "https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/"
    "managing-protected-branches/about-protected-branches",
)
ALERTS_REF = (
    "GitHub: Dependabot alerts",
    "https://docs.github.com/en/code-security/concepts/supply-chain-security/dependabot-alerts",
)
UPDATES_REF = (
    "GitHub: Dependabot security updates",
    "https://docs.github.com/en/code-security/concepts/supply-chain-security/"
    "dependabot-security-updates",
)
SECRETS_REF = (
    "GitHub: secret scanning",
    "https://docs.github.com/en/code-security/concepts/secret-security/secret-scanning",
)
PUSH_REF = (
    "GitHub: push protection",
    "https://docs.github.com/en/code-security/concepts/secret-security/push-protection",
)
SCANNING_REF = (
    "GitHub: code scanning",
    "https://docs.github.com/en/code-security/concepts/code-scanning/code-scanning",
)

_SETTINGS = "On GitHub, open the repo's Settings, Advanced Security."
_RECHECK = "Run the check on the Cloud page to confirm."

GITHUB_REPOS: tuple[Code, ...] = (
    Code(
        "SF-CLD-601",
        "Default branch isn't protected",
        ("cloud.github.branch_unprotected.",),
        owasp=MISCONFIG,
        preset=Preset(
            why="The repo's default branch has no protection rule. Anyone who can push, or "
            "anyone holding a leaked token that can, is able to rewrite its history, delete it "
            "or put code on it with no pull request and no checks.",
            steps=(
                "On GitHub, open the repo's Settings, Rules, Rulesets.",
                "Add a branch ruleset that targets the default branch.",
                "Tick Restrict deletions and Block force pushes. In a team, also require a "
                "pull request before merging.",
                _RECHECK,
            ),
            false_alarm="If you work alone and push straight to the branch on purpose, "
            "blocking force pushes and deletion still costs nothing. If you don't want any "
            "rule, mark it as expected.",
            refs=(BRANCH_REF,),
        ),
    ),
    Code(
        "SF-CLD-602",
        "Dependabot alerts are off",
        ("cloud.github.dependabot_alerts_off.",),
        owasp=SUPPLY_CHAIN,
        cwe=(1104,),
        preset=Preset(
            why="Dependabot alerts are off for this repo. GitHub then doesn't tell you when a "
            "package the repo uses gets a known security hole, so you only find out if you "
            "look it up yourself.",
            steps=(
                _SETTINGS,
                "Turn on Dependabot alerts. It's free on public and private repos.",
                _RECHECK,
            ),
            false_alarm="If another tool already watches this repo's packages and someone "
            "reads its alerts, mark it as expected.",
            refs=(ALERTS_REF,),
        ),
    ),
    Code(
        "SF-CLD-603",
        "Dependabot security updates are off",
        ("cloud.github.dependabot_updates_off.",),
        owasp=SUPPLY_CHAIN,
        cwe=(1104,),
        preset=Preset(
            why="Dependabot security updates are off or paused for this repo. Dependabot "
            "still alerts you about a package with a known hole, but it doesn't open the pull "
            "request that moves the package to a fixed version.",
            steps=(
                _SETTINGS,
                "Turn on Dependabot security updates. It's free on public and private repos.",
                "If GitHub paused them because the repo was quiet, turn them back on there.",
                _RECHECK,
            ),
            false_alarm="If Renovate or another tool opens these pull requests for you, mark "
            "it as expected.",
            refs=(UPDATES_REF,),
        ),
    ),
    Code(
        "SF-CLD-604",
        "Secret scanning is off on a public repo",
        ("cloud.github.secret_scanning_off.",),
        owasp=MISCONFIG,
        cwe=(798,),
        preset=Preset(
            why="Secret scanning is off for this public repo. GitHub then doesn't look for "
            "keys and tokens in what gets committed, and in a public repo anyone, including "
            "bots that search for them, can read a key minutes after the push.",
            steps=(
                _SETTINGS,
                "Turn on secret scanning. It's free on public repos.",
                "Turn on push protection as well, so a key is stopped before it lands.",
                _RECHECK,
            ),
            false_alarm="A private repo isn't flagged here: there the feature is part of a "
            "paid GitHub plan. On a public repo there's no good reason to leave it off.",
            refs=(SECRETS_REF,),
        ),
    ),
    Code(
        "SF-CLD-605",
        "Push protection is off",
        ("cloud.github.push_protection_off.",),
        owasp=MISCONFIG,
        cwe=(798,),
        preset=Preset(
            why="Secret scanning is on for this repo but push protection is off. A key is "
            "then found only after it's pushed, when it's already in the history and has to "
            "be replaced. Push protection stops the push instead.",
            steps=(
                _SETTINGS,
                "Under secret scanning, turn on push protection.",
                _RECHECK,
            ),
            false_alarm="If a check on every developer's machine or in CI already blocks "
            "commits that hold a key, mark it as expected.",
            refs=(PUSH_REF,),
        ),
    ),
    Code(
        "SF-CLD-606",
        "Code scanning isn't set up",
        ("cloud.github.code_scanning_off.",),
        owasp=MISCONFIG,
        preset=Preset(
            why="No code scanning is set up for this repo. GitHub then doesn't check its code "
            "for security bugs on each push and pull request, so a mistake such as an "
            "injection is only caught if someone spots it in review.",
            steps=(
                _SETTINGS,
                "Under code scanning, choose Set up, Default. It runs CodeQL with no workflow "
                "file to write.",
                _RECHECK,
            ),
            false_alarm="SecFlash's own code scan, or another tool that doesn't upload its "
            "results to GitHub, may already cover this repo. Mark it as expected then.",
            refs=(SCANNING_REF,),
        ),
    ),
)
