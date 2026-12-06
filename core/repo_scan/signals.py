"""The shape of the repo scan's service catalogue: one plain entry per service with its category,
how to spot it in a repo, the page its signals were read from, and which SecFlash integration reads
its account, if any.

Signals name what a repo shows: packages it installs, files, env var names, Docker images, GitHub
Actions, Terraform providers or resources, and commands in workflows or compose files.
A trailing * matches a prefix. Go modules match whole path parts; a Terraform name matches its
provider or any resource starting with that name.

Uses: dataclasses. Used by: core.repo_scan (catalogue, services_stack, services_tools, gaps).
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Signals:
    npm: tuple[str, ...] = ()
    pypi: tuple[str, ...] = ()
    go: tuple[str, ...] = ()
    files: tuple[str, ...] = ()
    env: tuple[str, ...] = ()
    images: tuple[str, ...] = ()
    actions: tuple[str, ...] = ()
    terraform: tuple[str, ...] = ()
    commands: tuple[str, ...] = ()


@dataclass(frozen=True)
class Service:
    id: str
    name: str
    category: str
    docs: str
    signals: Signals
    # A key of worker.jobs.cloud.PROVIDERS, which is also its Integrations card's id.
    integration: str | None = None


CATEGORIES = {
    "hosting": "Hosting",
    "database": "Database",
    "auth": "Login",
    "payments": "Payments",
    "email": "Email",
    "analytics": "Analytics",
    "error_tracking": "Error tracking",
    "cdn_waf": "CDN or WAF",
    "storage": "Storage",
    "ai": "AI",
    "queue": "Queue",
}
