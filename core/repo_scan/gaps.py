"""The repo scan's suggestions: what a production web app usually has, what shows we found it, and
what could fill the gap. A suggestion is not an issue: it has no severity, moves no score and sends
no alert. A repo can't prove something is missing (a WAF or backups often live outside it), so each
one says "We didn't find" and never "You have no".

Each list starts with the free or open options. NO AFFILIATE LINKS: every url is the project's own
plain page, and nobody pays to be listed. If one is ever added, the page must say so on that link
and a comment here must say which one is paid. tests/test_repo_scan.py refuses a url with a query.

Uses: dataclasses, core.repo_scan.signals. Used by: core.repo_scan.detect,
app.services.repo_scan, tests.
"""

from dataclasses import dataclass

from core.repo_scan.signals import Signals


@dataclass(frozen=True)
class Option:
    name: str
    url: str
    note: str
    free: bool = True


@dataclass(frozen=True)
class Gap:
    id: str
    title: str
    why: str
    options: tuple[Option, ...]
    # Finding a service of this catalogue category covers the gap, as does any of found_by.
    category: str | None = None
    found_by: Signals = Signals()


GAPS: tuple[Gap, ...] = (
    Gap(
        "error_tracking",
        "We didn't find error tracking in this repo.",
        "Without it, you hear about a crash from a user, if at all.",
        (
            Option("GlitchTip", "https://glitchtip.com/", "Open source, runs on your server"),
            Option("Sentry", "https://sentry.io/", "Free plan for one person"),
            Option("Bugsnag", "https://www.bugsnag.com/", "Paid, with a free tier", free=False),
        ),
        category="error_tracking",
    ),
    Gap(
        "waf_cdn",
        "We didn't find a WAF or CDN in front in this repo.",
        "One in front takes bad traffic and traffic spikes before they reach your app.",
        (
            Option(
                "Cloudflare",
                "https://www.cloudflare.com/plans/",
                "Free plan, SecFlash can read it",
            ),
            Option("Coraza", "https://coraza.io/", "Open source WAF for your own proxy"),
            Option("Fastly", "https://www.fastly.com/", "Paid, with a free tier", free=False),
        ),
        category="cdn_waf",
        found_by=Signals(
            images=("owasp/modsecurity-crs", "crowdsecurity/crowdsec"),
            terraform=("aws_wafv2", "aws_waf"),
        ),
    ),
    Gap(
        "rate_limiting",
        "We didn't find rate limiting in this repo.",
        "It keeps one client from guessing passwords or running up your bill. A limit set at your "
        "proxy or CDN won't show up here.",
        (
            Option(
                "express-rate-limit",
                "https://express-rate-limit.mintlify.app/",
                "Open source, for Node",
            ),
            Option("SlowAPI", "https://slowapi.readthedocs.io/", "Open source, for Python"),
            Option(
                "Cloudflare rate limiting",
                "https://developers.cloudflare.com/waf/rate-limiting-rules/",
                "Free plan includes a basic rule",
            ),
            Option("Arcjet", "https://arcjet.com/", "Paid, with a free tier", free=False),
        ),
        found_by=Signals(
            npm=(
                "express-rate-limit",
                "express-slow-down",
                "rate-limiter-flexible",
                "@fastify/rate-limit",
                "@nestjs/throttler",
                "@upstash/ratelimit",
                "@arcjet/*",
            ),
            pypi=("slowapi", "flask-limiter", "django-ratelimit", "fastapi-limiter"),
            go=(
                "github.com/ulule/limiter",
                "github.com/didip/tollbooth",
                "github.com/go-chi/httprate",
                "golang.org/x/time",
            ),
            terraform=("cloudflare_rate_limit",),
        ),
    ),
    Gap(
        "backups",
        "We didn't find backups in this repo.",
        "Hosted databases often back up on their own, so check yours is on and try a restore.",
        (
            Option("restic", "https://restic.net/", "Open source, encrypted"),
            Option("pgBackRest", "https://pgbackrest.org/", "Open source, for PostgreSQL"),
            Option("Litestream", "https://litestream.io/", "Open source, for SQLite"),
            Option(
                "Your host's backups",
                "https://docs.hetzner.com/cloud/servers/backups-snapshots/overview/",
                "Usually a small paid add-on, for example Hetzner",
                free=False,
            ),
        ),
        found_by=Signals(
            images=(
                "offen/docker-volume-backup",
                "prodrigestivill/postgres-backup-local",
                "tiredofit/db-backup",
                "litestream/litestream",
            ),
            terraform=("aws_backup",),
            commands=(
                "pg_dump",
                "pg_dumpall",
                "mysqldump",
                "mongodump",
                "restic",
                "borgmatic",
                "pgbackrest",
                "wal-g",
                "litestream",
            ),
        ),
    ),
    Gap(
        "uptime",
        "We didn't find uptime checks in this repo.",
        "SecFlash already watches this app's address from its own server. A check from outside "
        "still tells you when that server is down.",
        (
            Option("Uptime Kuma", "https://uptime.kuma.pet/", "Open source, runs on your server"),
            Option("Gatus", "https://gatus.io/", "Open source, runs on your server"),
            Option("UptimeRobot", "https://uptimerobot.com/", "Free plan"),
            Option(
                "Better Stack",
                "https://betterstack.com/uptime",
                "Paid, with a free tier",
                free=False,
            ),
        ),
        found_by=Signals(
            images=("louislam/uptime-kuma", "twin/gatus", "twinproduction/gatus"),
            actions=("upptime/uptime-monitor",),
            terraform=("uptimerobot", "betteruptime"),
        ),
    ),
    Gap(
        "dependency_updates",
        "We didn't find automatic dependency updates in this repo.",
        "New holes in your packages get fixed upstream. A bot opens the update for you.",
        (
            Option(
                "Dependabot",
                "https://docs.github.com/code-security/dependabot",
                "Free on GitHub",
            ),
            Option("Renovate", "https://docs.renovatebot.com/", "Open source"),
        ),
        found_by=Signals(
            files=(
                ".github/dependabot.yml",
                ".github/dependabot.yaml",
                "renovate.json",
                "renovate.json5",
                ".renovaterc",
                ".renovaterc.json",
                ".github/renovate.json",
                ".github/renovate.json5",
            ),
        ),
    ),
    Gap(
        "ci_security",
        "We didn't find CI security checks in this repo.",
        "Checks on each pull request catch a problem before it ships, not after the next scan.",
        (
            Option(
                "OSV-Scanner",
                "https://google.github.io/osv-scanner/",
                "Open source, finds known holes in packages",
            ),
            Option("Gitleaks", "https://gitleaks.io/", "Open source, finds committed keys"),
            Option("Trivy", "https://trivy.dev/", "Open source, finds risky config"),
            Option("CodeQL", "https://codeql.github.com/", "Free on public repos"),
            Option(
                "Semgrep",
                "https://semgrep.dev/",
                "Open source engine, paid rules and cloud",
                free=False,
            ),
        ),
        found_by=Signals(
            actions=(
                "github/codeql-action",
                "actions/dependency-review-action",
                "aquasecurity/trivy-action",
                "google/osv-scanner-action",
                "gitleaks/gitleaks-action",
                "trufflesecurity/trufflehog",
                "semgrep/semgrep-action",
                "returntocorp/semgrep-action",
                "snyk/actions",
                "zaproxy/action-baseline",
                "zaproxy/action-full-scan",
                "ossf/scorecard-action",
                "bridgecrewio/checkov-action",
            ),
            commands=(
                "semgrep",
                "opengrep",
                "gitleaks",
                "trufflehog",
                "trivy",
                "osv-scanner",
                "snyk",
                "bandit",
                "gosec",
                "checkov",
            ),
        ),
    ),
)  # fmt: skip
