"""The Asana backend of the issues sync: tasks in one project, on the fixed host app.asana.com,
no redirects, a personal access token sent as `Authorization: Bearer`
(https://developers.asana.com/docs/personal-access-token). Asana tasks have no open or closed
states beyond `completed`: fixed and ignored complete the task (the comment says which), came back
marks it not completed again. Calls, from https://developers.asana.com/reference: get a project
(GET /projects/{gid}), create a task (POST /tasks, in the project), read and update it
(GET and PUT /tasks/{gid}) and comment (POST /tasks/{gid}/stories). The description is html_notes
built from escaped text (worker.jobs.trackers.html_body); if Asana refuses it, the task is opened
with the same text as plain notes. Errors are fixed sentences: nothing Asana says is echoed and
the token is never in them.

Uses: httpx, worker.jobs.github_issue_text, worker.jobs.http_errors,
worker.jobs.trackers (base, html_body). Used by: worker.jobs.trackers.connect.
"""

import re
from typing import Any

import httpx

from worker.jobs import github_issue_text as text
from worker.jobs.http_errors import http_error_text
from worker.jobs.trackers import html_body
from worker.jobs.trackers.base import Created, TrackerError, api_client

API = "https://app.asana.com/api/1.0"
WEB = "https://app.asana.com"
GID = re.compile(r"\d{1,30}")


def client(token: str) -> httpx.Client:
    return api_client(
        API, headers={"Authorization": f"Bearer {token}", "Accept": "application/json"}
    )


def _plain(finding: Any, app: Any, base: str) -> str:
    parts = []
    for b in text.issue_blocks(finding, app, base):
        if b.kind == "ol":
            parts.append("\n".join(f"{i}. {step}" for i, step in enumerate(b.items, 1)))
        elif b.kind == "link":
            parts.append(f"{b.text}: {b.href}")
        else:
            parts.append(b.text)
    return "\n\n".join(parts)


class Asana:
    tracker = "asana"
    name = "Asana"

    def __init__(self, c: httpx.Client, project: str) -> None:
        if not GID.fullmatch(project):
            raise TrackerError("An Asana project ID is the long number in the project's address.")
        self.c = c
        self.project = project
        self.scope = f"asana/{project}"

    def call(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ) -> httpx.Response:
        try:
            r = self.c.request(method, path, json=body, params=params)
        except httpx.HTTPError as exc:
            raise TrackerError(f"Could not reach Asana ({http_error_text(exc)}).") from exc
        if r.status_code == 401:
            raise TrackerError("Asana refused the token. Check it in Integrations → Asana.")
        if r.status_code == 429:
            raise TrackerError("Asana says too many requests. The next sync goes on from here.")
        if r.is_redirect:
            raise TrackerError("Asana answered with a redirect, which SecFlash doesn't follow.")
        if r.status_code >= 500:
            raise TrackerError(f"Asana answered HTTP {r.status_code}. The next sync tries again.")
        return r

    @staticmethod
    def _data(r: httpx.Response) -> dict[str, Any]:
        try:
            data = r.json().get("data")
        except (ValueError, AttributeError):
            data = None
        if not isinstance(data, dict):
            raise TrackerError("Asana's answer couldn't be read.")
        return data

    def prepare(self) -> str:
        """Check the token can open the project, so a lost permission never reads as tasks gone."""
        r = self.call("GET", f"/projects/{self.project}", params={"opt_fields": "name,archived"})
        if r.status_code in (403, 404):
            raise TrackerError(
                f"The token can't open Asana project {self.project}. Check the ID, and that the "
                "token's account is a member of the project."
            )
        if r.status_code != 200:
            raise TrackerError(f"Asana answered {r.status_code} for project {self.project}.")
        data = self._data(r)
        if data.get("archived"):
            raise TrackerError(f"Asana project {data.get('name')} is archived.")
        return f"Connected to Asana project {data.get('name')}."

    def before_create(self) -> None:
        pass  # Asana has tags, but the sync doesn't need one

    def create(self, title: str, finding: Any, app: Any, base: str) -> Created:
        task: dict[str, Any] = {
            "name": " ".join(title.split()),
            "html_notes": html_body.asana_body(finding, app, base),
            "projects": [self.project],
        }
        params = {"opt_fields": "permalink_url"}
        r = self.call("POST", "/tasks", {"data": task}, params)
        if r.status_code == 400:  # the HTML refused: the same text as plain notes
            del task["html_notes"]
            task["notes"] = _plain(finding, app, base)
            r = self.call("POST", "/tasks", {"data": task}, params)
        if r.status_code in (403, 404):
            raise TrackerError(f"The token can't add tasks to Asana project {self.project}.")
        if r.status_code != 201:
            raise TrackerError(f"Asana refused the new task (HTTP {r.status_code}).")
        data = self._data(r)
        gid = str(data.get("gid") or "")
        if not GID.fullmatch(gid):
            raise TrackerError("Asana didn't open the task.")
        url = str(data.get("permalink_url") or f"{WEB}/0/{self.project}/{gid}")
        return Created(number=0, url=url[:512], ref=gid)

    def state(self, m: Any) -> str | None:
        r = self.call("GET", f"/tasks/{m.ref}", params={"opt_fields": "completed"})
        if r.status_code in (404, 410):
            return None
        if r.status_code != 200:
            raise TrackerError(f"Asana answered {r.status_code} for a task.")
        return "closed" if self._data(r).get("completed") else "open"

    def _move(self, m: Any, completed: bool, comment: str) -> None:
        r = self.call("PUT", f"/tasks/{m.ref}", {"data": {"completed": completed}})
        if r.status_code != 200:
            raise TrackerError(f"Asana answered {r.status_code} when changing a task.")
        # After the change: if the comment fails, the next sync sees it done, so no second one.
        c = self.call("POST", f"/tasks/{m.ref}/stories", {"data": {"text": comment}})
        if c.status_code != 201:
            raise TrackerError(f"Asana answered {c.status_code} when commenting on a task.")

    def close_issue(self, m: Any, comment: str, why: str) -> None:
        self._move(m, True, comment)

    def reopen_issue(self, m: Any, comment: str) -> None:
        self._move(m, False, comment)
