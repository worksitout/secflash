"""The Jira site address and project key, which a person types: strict checks, because the site is
the one address in the integrations that isn't a constant. https, one name under .atlassian.net,
nothing else (no port, path, query or login part).

Uses: re. Used by: app.services.settings, worker.jobs.trackers (jira, connect).
"""

import re

_SITE = re.compile(r"https://[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.atlassian\.net/?")
_PROJECT = re.compile(r"[A-Z][A-Z0-9_]{0,31}")


class JiraSiteInvalid(ValueError):
    """Says what the setting has to look like."""


def clean_site(value: str) -> str:
    """The site as https://name.atlassian.net, or JiraSiteInvalid."""
    site = value.strip().lower()
    if not _SITE.fullmatch(site):
        raise JiraSiteInvalid("The Jira site looks like https://acme.atlassian.net, with no path.")
    return site.rstrip("/")


def clean_project(value: str) -> str:
    """The project key in capitals (it goes in an API path), or JiraSiteInvalid."""
    key = value.strip().upper()
    if not _PROJECT.fullmatch(key):
        raise JiraSiteInvalid("A Jira project key looks like SEC: letters, digits and _.")
    return key
