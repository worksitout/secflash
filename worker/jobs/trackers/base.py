"""What every issue tracker gives the sync loop: the error types (plain sentences, never a key),
what opening an issue returns and the calls the loop makes, plus an HTTP client with no redirects
and no proxy from the environment.

Uses: httpx. Used by: worker.jobs.trackers (linear, jira, plane, asana, connect),
worker.jobs.github_issues, app.services.github (GitHubError is a TrackerError).
"""

from dataclasses import dataclass
from typing import Any, Protocol

import httpx

TIMEOUT = 20


class TrackerError(Exception):
    """A plain sentence for the person: what went wrong. Stops the sync; never holds a key."""


class Stuck(TrackerError):
    """This one issue can't move (say Jira's workflow has no way there): the sync goes on."""


@dataclass(frozen=True)
class Created:
    number: int  # GitHub's issue number, or the number in ENG-12
    url: str
    ref: str = ""  # the tracker's own id for later calls; empty on GitHub, which uses the number
    key: str = ""  # what a person reads: ENG-12


class Tracker(Protocol):
    """The calls the sync loop makes. `m` is the app.models.GithubIssue row of an issue."""

    tracker: str  # github, linear, jira, plane or asana
    name: str  # GitHub, Linear, Jira, Plane or Asana
    scope: str  # where issues live: stored on each row, so a new place starts its own issues

    def before_create(self) -> None: ...

    def create(self, title: str, finding: Any, app: Any, base: str) -> Created: ...

    def state(self, m: Any) -> str | None:
        """open or closed, or None when the issue is gone."""
        ...

    def close_issue(self, m: Any, comment: str, why: str) -> None:
        """why is fixed or ignored."""
        ...

    def reopen_issue(self, m: Any, comment: str) -> None: ...


def api_client(base_url: str, **kw: Any) -> httpx.Client:
    """A client pinned to one vendor host (integrations plan, rule 5): never follows a redirect."""
    headers = {"User-Agent": "SecFlash (self-hosted)", **kw.pop("headers", {})}
    return httpx.Client(
        base_url=base_url,
        headers=headers,
        timeout=TIMEOUT,
        follow_redirects=False,
        trust_env=False,
        **kw,
    )
