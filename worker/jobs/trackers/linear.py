"""The Linear backend of the issues sync: GraphQL on the fixed host api.linear.app, no redirects,
a personal API key sent as `Authorization: <key>` (no Bearer). The team setting takes the team's
key (ENG) or ID. Fixed goes to the team's first completed state, ignored to its first canceled
one, came back to its backlog (or else its first unstarted or started state). Errors are plain
sentences from fixed text: nothing Linear says is echoed, and the key is never in them.

Uses: httpx, worker.jobs.github_issue_text, worker.jobs.http_errors, worker.jobs.trackers.base.
Used by: worker.jobs.trackers.connect.
"""

from typing import Any

import httpx

from worker.jobs import github_issue_text as text
from worker.jobs.http_errors import http_error_text
from worker.jobs.trackers.base import Created, TrackerError, api_client

API = "https://api.linear.app"
OPEN_ORDER = ("backlog", "unstarted", "started")  # the first of these a team has: where it reopens
TEAMS = "query { teams(first: 250) { nodes { id key name } } }"
STATES = "query($id: String!) { team(id: $id) { states { nodes { id type position } } } }"
ISSUE = "query($id: String!) { issue(id: $id) { id trashed state { type } } }"
CREATE = """mutation($input: IssueCreateInput!) {
  issueCreate(input: $input) { success issue { id identifier number url } }
}"""
MOVE = """mutation($id: String!, $state: String!) {
  issueUpdate(id: $id, input: { stateId: $state }) { success }
}"""
COMMENT = """mutation($input: CommentCreateInput!) {
  commentCreate(input: $input) { success }
}"""
PERMISSION = "Give the key Read and Write on this team in Linear's security settings."


class NotFound(TrackerError):
    """Linear doesn't know this id, or won't show it to this key."""


def client(key: str) -> httpx.Client:
    return api_client(API, headers={"Authorization": key, "Content-Type": "application/json"})


class Linear:
    tracker = "linear"
    name = "Linear"

    def __init__(self, c: httpx.Client, team: str) -> None:
        self.c = c
        self.team = team
        self.scope = team  # the team's ID once prepare() has found it
        self.states: dict[str, str] = {}  # state type -> the id of its first state

    def call(self, query: str, variables: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            r = self.c.post("/graphql", json={"query": query, "variables": variables or {}})
        except httpx.HTTPError as exc:
            raise TrackerError(f"Could not reach Linear ({http_error_text(exc)}).") from exc
        try:
            data = r.json()
        except ValueError:
            data = {}
        data = data if isinstance(data, dict) else {}
        errors = [e for e in data.get("errors") or [] if isinstance(e, dict)]
        codes = {str((e.get("extensions") or {}).get("code") or "") for e in errors}
        if r.status_code == 429 or "RATELIMITED" in codes:
            raise TrackerError("Linear says too many requests. The next sync goes on from here.")
        if r.status_code == 401 or "AUTHENTICATION_ERROR" in codes:
            raise TrackerError("Linear refused the API key. Check it in Integrations → Linear.")
        if r.status_code == 403 or "FORBIDDEN" in codes:
            raise TrackerError(f"Linear refused this: the key lacks permission. {PERMISSION}")
        if errors:
            if any("not found" in str(e.get("message", "")).lower() for e in errors):
                raise NotFound("Linear can't find that.")
            raise TrackerError("Linear refused the request.")
        if r.status_code != 200:
            raise TrackerError(f"Linear answered HTTP {r.status_code}.")
        out = data.get("data")
        if not isinstance(out, dict):
            raise TrackerError("Linear's answer couldn't be read.")
        return out

    def prepare(self) -> str:
        """Find the team and its states; says what it found, for the Test button."""
        nodes = (self.call(TEAMS).get("teams") or {}).get("nodes") or []
        wanted = self.team.lower()
        found = next(
            (t for t in nodes if wanted in (str(t.get("id")).lower(), str(t.get("key")).lower())),
            None,
        )
        if found is None:
            raise TrackerError(
                f"The key can't see team {self.team}. Check the team, and that the key is allowed "
                "on it."
            )
        self.scope = str(found["id"])
        team = self.call(STATES, {"id": self.scope}).get("team") or {}
        states = (team.get("states") or {}).get("nodes") or []
        for s in sorted(states, key=lambda s: s.get("position") or 0):
            self.states.setdefault(str(s.get("type")), str(s.get("id")))
        if "completed" not in self.states or not any(t in self.states for t in OPEN_ORDER):
            raise TrackerError(f"Team {found.get('key')} has no done or open state to move to.")
        return f"Connected to team {found.get('name')} ({found.get('key')})."

    def before_create(self) -> None:
        pass  # Linear's labels are per team, and the sync doesn't need one

    def create(self, title: str, finding: Any, app: Any, base: str) -> Created:
        body = text.issue_body(finding, app, base, small=False)
        made = self.call(
            CREATE, {"input": {"teamId": self.scope, "title": title, "description": body}}
        ).get("issueCreate")
        issue = made.get("issue") if isinstance(made, dict) else None
        if not isinstance(made, dict) or not made.get("success") or not isinstance(issue, dict):
            raise TrackerError("Linear didn't open the issue.")
        return Created(
            number=int(issue.get("number") or 0),
            url=str(issue.get("url") or "")[:512],
            ref=str(issue["id"]),
            key=str(issue.get("identifier") or "")[:64],
        )

    def state(self, m: Any) -> str | None:
        try:
            issue = self.call(ISSUE, {"id": m.ref}).get("issue")
        except NotFound:
            return None
        if not isinstance(issue, dict) or issue.get("trashed"):
            return None
        kind = (issue.get("state") or {}).get("type")
        return "closed" if kind in ("completed", "canceled") else "open"

    def _move(self, m: Any, state: str, comment: str) -> None:
        # The move first: if the comment fails, the next sync sees it moved and won't comment twice.
        moved = self.call(MOVE, {"id": m.ref, "state": state}).get("issueUpdate") or {}
        if not moved.get("success"):
            raise TrackerError(f"Linear didn't change {m.key}.")
        noted = self.call(COMMENT, {"input": {"issueId": m.ref, "body": comment}})
        if not (noted.get("commentCreate") or {}).get("success"):
            raise TrackerError(f"Linear didn't take the comment on {m.key}.")

    def close_issue(self, m: Any, comment: str, why: str) -> None:
        wanted = "canceled" if why == "ignored" else "completed"
        self._move(m, self.states.get(wanted) or self.states["completed"], comment)

    def reopen_issue(self, m: Any, comment: str) -> None:
        state = next(self.states[t] for t in OPEN_ORDER if t in self.states)
        self._move(m, state, comment)
