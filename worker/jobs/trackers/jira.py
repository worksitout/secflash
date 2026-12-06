"""The Jira Cloud backend of the issues sync, REST v3 with an email and a scoped API token (Basic).
Atlassian takes scoped tokens only on its gateway, so calls go to the fixed host api.atlassian.com
with the site's cloud ID; the site itself (checked by core.jira_site, no redirects) only gets one
call with no credentials, _edge/tenant_info, for that ID. Fixed moves an issue through a transition
to the done category, ignored prefers a done one named like "Won't do", came back moves it to the
to do category (or else in progress). A workflow with no way there marks that one issue Stuck.
Text is Atlassian Document Format, so nothing from a site is read as markup.

Uses: httpx, core.jira_site, worker.jobs.github_issue_text, worker.jobs.http_errors,
worker.jobs.trackers.base. Used by: worker.jobs.trackers.connect.
"""

import re
from typing import Any
from urllib.parse import urlsplit

import httpx

from core.jira_site import clean_project, clean_site
from worker.jobs import github_issue_text as text
from worker.jobs.http_errors import http_error_text
from worker.jobs.trackers.base import TIMEOUT, Created, Stuck, TrackerError, api_client

API = "https://api.atlassian.com"
LABEL = "secflash"
CLOUD_ID = re.compile(r"[0-9a-fA-F-]{36}")
FIELD = re.compile(r"[\w.-]{1,64}")
NOT_DONE = re.compile(r"won.?t|cancel|reject|declin", re.IGNORECASE)
SCOPES = "read:jira-work and write:jira-work"


def cloud_id(site: str) -> str:
    """Ask the site for its cloud ID. No credentials go to this address."""
    host = urlsplit(site).hostname
    try:
        r = httpx.get(
            f"{site}/_edge/tenant_info", timeout=TIMEOUT, follow_redirects=False, trust_env=False
        )
    except httpx.HTTPError as exc:
        raise TrackerError(f"Could not reach {host} ({http_error_text(exc)}).") from exc
    try:
        found = r.json().get("cloudId") if r.status_code == 200 else None
    except (ValueError, AttributeError):
        found = None
    if not isinstance(found, str) or not CLOUD_ID.fullmatch(found):
        raise TrackerError(f"{host} doesn't answer like a Jira site. Check the site address.")
    return found


def client(cloud: str, email: str, token: str) -> httpx.Client:
    return api_client(
        f"{API}/ex/jira/{cloud}/rest/api/3",
        auth=httpx.BasicAuth(email, token),
        headers={"Accept": "application/json"},
    )


def pick(transitions: list[dict[str, Any]], wanted: tuple[str, ...]) -> dict[str, Any] | None:
    """The first transition to the first status category in `wanted`, or None."""
    for category in wanted:
        for t in transitions:
            if ((t.get("to") or {}).get("statusCategory") or {}).get("key") == category:
                return t
    return None


def _error_fields(r: httpx.Response) -> list[str]:
    """The field names in a Jira 400, never its messages (they can quote what was sent)."""
    try:
        errors = r.json().get("errors")
    except (ValueError, AttributeError):
        return []
    return [k for k in errors if FIELD.fullmatch(str(k))][:5] if isinstance(errors, dict) else []


class Jira:
    tracker = "jira"
    name = "Jira"

    def __init__(self, c: httpx.Client, site: str, project: str, issue_type: str) -> None:
        self.c = c
        self.site = clean_site(site)
        self.project = clean_project(project)
        self.issue_type = issue_type or "Task"
        self.scope = f"{urlsplit(self.site).hostname}/{self.project}"

    def call(self, method: str, path: str, body: dict[str, Any] | None = None) -> httpx.Response:
        try:
            r = self.c.request(method, path, json=body)
        except httpx.HTTPError as exc:
            raise TrackerError(f"Could not reach Jira ({http_error_text(exc)}).") from exc
        if r.status_code in (401, 403):
            raise TrackerError(
                f"Jira refused the email or token (HTTP {r.status_code}). Check them, and that "
                f"the token has {SCOPES}."
            )
        if r.status_code == 429:
            raise TrackerError("Jira says too many requests. The next sync goes on from here.")
        if r.is_redirect:
            raise TrackerError("Jira answered with a redirect, which SecFlash doesn't follow.")
        if r.status_code >= 500:
            raise TrackerError(f"Jira answered HTTP {r.status_code}. The next sync tries again.")
        return r

    def prepare(self) -> str:
        """Check the token can see the project, so a lost permission never reads as issues gone."""
        r = self.call("GET", f"/project/{self.project}")
        if r.status_code == 404:
            raise TrackerError(f"The token can't see Jira project {self.project}.")
        if r.status_code != 200:
            raise TrackerError(f"Jira answered {r.status_code} for project {self.project}.")
        return f"Connected to Jira project {self.project}."

    def before_create(self) -> None:
        pass  # Jira makes a label the first time it is used

    def create(self, title: str, finding: Any, app: Any, base: str) -> Created:
        fields: dict[str, Any] = {
            "project": {"key": self.project},
            "issuetype": {"name": self.issue_type},
            "summary": " ".join(title.split())[:255],
            "description": text.issue_adf(finding, app, base),
            "labels": [LABEL],
        }
        r = self.call("POST", "/issue", {"fields": fields})
        if r.status_code == 400 and "labels" in _error_fields(r):  # not on this project's screen
            del fields["labels"]
            r = self.call("POST", "/issue", {"fields": fields})
        if r.status_code != 201:
            named = ", ".join(_error_fields(r))
            raise TrackerError(
                f"Jira refused the new issue (HTTP {r.status_code})"
                + (f", about: {named}." if named else ".")
                + " Check the project and the issue type; SecFlash can't fill in other required "
                "fields."
            )
        data = r.json()
        key = str(data["key"])
        tail = key.rsplit("-", 1)[-1]
        return Created(
            number=int(tail) if tail.isdigit() else 0,
            url=f"{self.site}/browse/{key}"[:512],
            ref=str(data["id"]),
            key=key[:64],
        )

    def state(self, m: Any) -> str | None:
        r = self.call("GET", f"/issue/{m.ref}?fields=status")
        if r.status_code in (404, 410):
            return None
        if r.status_code != 200:
            raise TrackerError(f"Jira answered {r.status_code} for {m.key}.")
        status = (r.json().get("fields") or {}).get("status") or {}
        category = (status.get("statusCategory") or {}).get("key")
        return "closed" if category == "done" else "open"

    def _transitions(self, m: Any) -> list[dict[str, Any]]:
        r = self.call("GET", f"/issue/{m.ref}/transitions")
        if r.status_code != 200:
            raise TrackerError(f"Jira answered {r.status_code} for the transitions of {m.key}.")
        return [t for t in r.json().get("transitions") or [] if isinstance(t, dict)]

    def _move(self, m: Any, chosen: dict[str, Any] | None, comment: str) -> None:
        if chosen is None:
            raise Stuck(f"Jira's workflow has no way to move {m.key} there from its status.")
        r = self.call("POST", f"/issue/{m.ref}/transitions", {"transition": {"id": chosen["id"]}})
        if r.status_code == 400:  # the transition asks for a field, or a rule blocks it
            raise Stuck(f"Jira's workflow refused to move {m.key}.")
        if r.status_code != 204:
            raise TrackerError(f"Jira answered {r.status_code} when moving {m.key}.")
        # After the move: if the comment fails, the next sync sees it moved and won't comment twice.
        c = self.call("POST", f"/issue/{m.ref}/comment", {"body": text.adf_note(comment)})
        if c.status_code != 201:
            raise TrackerError(f"Jira answered {c.status_code} when commenting on {m.key}.")

    def close_issue(self, m: Any, comment: str, why: str) -> None:
        options = self._transitions(m)
        chosen = None
        if why == "ignored":
            done = [t for t in options if pick([t], ("done",))]
            chosen = next((t for t in done if NOT_DONE.search(str(t.get("name")))), None)
        self._move(m, chosen or pick(options, ("done",)), comment)

    def reopen_issue(self, m: Any, comment: str) -> None:
        self._move(m, pick(self._transitions(m), ("new", "indeterminate")), comment)
