"""The Plane backend of the issues sync: work items in one project, on Plane Cloud
(api.plane.so) or a self-hosted Plane whose address a person typed. REST API v1 with the key in
`X-API-Key` (https://developers.plane.so/api-reference/introduction). A self-hosted address is
checked like a scan target and every request goes through the SSRF guard pinned to its host, with
no redirects (core.service_urls, core.targets), the rule a self-hosted GitLab follows.
The project setting takes the project's identifier (SEC) or its ID. Fixed moves a work item to
the project's first completed state, ignored to its first cancelled one, came back to its backlog
(or else its first unstarted or started state); each move gets a comment. Calls, from
https://developers.plane.so/api-reference: list projects and states, create
(POST .../work-items/), read and update (GET and PATCH .../work-items/{id}/) and comment
(POST .../work-items/{id}/comments/). Text is HTML built from escaped text
(worker.jobs.trackers.html_body). Errors are fixed sentences: nothing Plane says is echoed and
the key is never in them. Plane allows 60 requests a minute per key; a 429 stops the sync, the
next one goes on from there.

Uses: httpx, core.service_urls, core.targets, worker.jobs.http_errors,
worker.jobs.trackers (base, html_body). Used by: worker.jobs.trackers.connect.
"""

import re
from typing import Any
from urllib.parse import urlsplit

import httpx

from core.service_urls import plane_web
from core.targets import TargetBlocked, guarded_client
from worker.jobs.http_errors import http_error_text
from worker.jobs.trackers import html_body
from worker.jobs.trackers.base import TIMEOUT, Created, TrackerError

OPEN_ORDER = ("backlog", "unstarted", "started")  # the first of these a project has: reopen there
CLOSED = ("completed", "cancelled")
PAGE = {"per_page": 100}
ID = re.compile(r"[A-Za-z0-9-]{1,64}")  # Plane's ids are UUIDs; they go in a path


def client(api: str, key: str) -> httpx.Client:
    """A guarded client that reaches only the Plane address's host, with the key in a header."""
    parts = urlsplit(api)
    c = guarded_client(
        [parts.port] if parts.port else [],
        timeout=TIMEOUT,
        follow_redirects=False,
        only_hosts=[parts.hostname or ""],
    )
    c.headers.update(
        {"X-API-Key": key, "Accept": "application/json", "User-Agent": "SecFlash (self-hosted)"}
    )
    return c


def _results(data: Any) -> list[dict[str, Any]]:
    """A list answer, or the `results` of a paginated one."""
    rows = data.get("results") if isinstance(data, dict) else data
    if not isinstance(rows, list):
        raise TrackerError("That address didn't answer like Plane.")
    return [r for r in rows if isinstance(r, dict)]


class Plane:
    tracker = "plane"
    name = "Plane"

    def __init__(self, c: httpx.Client, api: str, workspace: str, project: str) -> None:
        self.c = c
        self.api = api
        self.web = plane_web(api)
        self.workspace = workspace
        self.project = project
        self.base = f"{api}/api/v1/workspaces/{workspace}"
        self.project_id = ""
        self.identifier = ""
        self.scope = f"{urlsplit(api).hostname}/{workspace}/{project}"  # the ID once prepared
        self.states: dict[str, str] = {}  # group -> the id of its first state
        self.groups: dict[str, str] = {}  # state id -> its group

    def call(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ) -> httpx.Response:
        try:
            r = self.c.request(method, f"{self.base}{path}", json=body, params=params)
        except TargetBlocked as exc:
            raise TrackerError(f"SecFlash doesn't reach that Plane address: {exc}.") from exc
        except httpx.HTTPError as exc:
            raise TrackerError(f"Could not reach Plane ({http_error_text(exc)}).") from exc
        if r.status_code == 401:
            raise TrackerError("Plane refused the API key. Check it in Integrations → Plane.")
        if r.status_code == 403:
            raise TrackerError(
                "Plane refused this: the key's account can't do it in that project. Make it a "
                "member of the project."
            )
        if r.status_code == 429:
            raise TrackerError("Plane says too many requests. The next sync goes on from here.")
        if r.is_redirect:
            raise TrackerError("Plane answered with a redirect, which SecFlash doesn't follow.")
        if r.status_code >= 500:
            raise TrackerError(f"Plane answered HTTP {r.status_code}. The next sync tries again.")
        return r

    @staticmethod
    def _json(r: httpx.Response) -> Any:
        try:
            return r.json()
        except ValueError as exc:
            raise TrackerError("That address didn't answer like Plane.") from exc

    def prepare(self) -> str:
        """Find the project and its states; says what it found, for the Test button."""
        r = self.call("GET", "/projects/", params=PAGE)
        if r.status_code == 404:
            raise TrackerError(f"Plane can't find workspace {self.workspace}. Check its name.")
        if r.status_code != 200:
            raise TrackerError(f"Plane answered {r.status_code} for the projects.")
        wanted = self.project.lower()
        found = next(
            (
                p
                for p in _results(self._json(r))
                if wanted in (str(p.get("id")).lower(), str(p.get("identifier")).lower())
            ),
            None,
        )
        if found is None:
            raise TrackerError(
                f"The key can't see project {self.project} in workspace {self.workspace}."
            )
        if not ID.fullmatch(str(found.get("id"))):
            raise TrackerError("That address didn't answer like Plane.")
        self.project_id = str(found["id"])
        self.identifier = str(found.get("identifier") or "")
        self.scope = f"{urlsplit(self.api).hostname}/{self.workspace}/{self.project_id}"
        s = self.call("GET", f"/projects/{self.project_id}/states/", params=PAGE)
        if s.status_code != 200:
            raise TrackerError(f"Plane answered {s.status_code} for the project's states.")
        states = _results(self._json(s))
        for st in sorted(states, key=lambda st: st.get("sequence") or 0):
            group, sid = str(st.get("group")), str(st.get("id"))
            self.groups[sid] = group
            self.states.setdefault(group, sid)
        if "completed" not in self.states or not any(g in self.states for g in OPEN_ORDER):
            raise TrackerError(f"Project {self.identifier} has no done or open state to move to.")
        return f"Connected to Plane project {found.get('name')} ({self.identifier})."

    def before_create(self) -> None:
        pass  # labels are per project in Plane, and the sync doesn't need one

    def create(self, title: str, finding: Any, app: Any, base: str) -> Created:
        body = {
            "name": " ".join(title.split())[:255],
            "description_html": html_body.plane_body(finding, app, base),
        }
        r = self.call("POST", f"/projects/{self.project_id}/work-items/", body)
        if r.status_code not in (200, 201):
            raise TrackerError(f"Plane refused the new work item (HTTP {r.status_code}).")
        data = self._json(r)
        if not isinstance(data, dict) or not ID.fullmatch(str(data.get("id"))):
            raise TrackerError("Plane didn't open the work item.")
        seq = data.get("sequence_id")
        number = int(str(seq)) if str(seq).isdigit() else 0
        key = f"{self.identifier}-{number}" if number else ""
        # The browse link (plane.so/changelog/cloud-mar-19-2025), else the project's list.
        place = f"browse/{key}/" if key else f"projects/{self.project_id}/issues/{data['id']}"
        return Created(
            number=number,
            url=f"{self.web}/{self.workspace}/{place}"[:512],
            ref=str(data["id"])[:64],
            key=key[:64],
        )

    def state(self, m: Any) -> str | None:
        r = self.call("GET", f"/projects/{self.project_id}/work-items/{m.ref}/")
        if r.status_code in (404, 410):
            return None
        if r.status_code != 200:
            raise TrackerError(f"Plane answered {r.status_code} for {m.key or 'a work item'}.")
        data = self._json(r)
        if not isinstance(data, dict) or data.get("deleted_at"):
            return None
        st = data.get("state")
        group = st.get("group") if isinstance(st, dict) else self.groups.get(str(st))
        if isinstance(st, dict) and group is None:
            group = self.groups.get(str(st.get("id")))
        return "closed" if group in CLOSED else "open"

    def _move(self, m: Any, state: str, comment: str) -> None:
        path = f"/projects/{self.project_id}/work-items/{m.ref}/"
        r = self.call("PATCH", path, {"state": state})
        if r.status_code != 200:
            raise TrackerError(f"Plane answered {r.status_code} when moving {m.key}.")
        # After the move: if the comment fails, the next sync sees it moved and won't comment twice.
        c = self.call("POST", f"{path}comments/", {"comment_html": html_body.plane_note(comment)})
        if c.status_code not in (200, 201):
            raise TrackerError(f"Plane answered {c.status_code} when commenting on {m.key}.")

    def close_issue(self, m: Any, comment: str, why: str) -> None:
        wanted = "cancelled" if why == "ignored" else "completed"
        self._move(m, self.states.get(wanted) or self.states["completed"], comment)

    def reopen_issue(self, m: Any, comment: str) -> None:
        state = next(self.states[g] for g in OPEN_ORDER if g in self.states)
        self._move(m, state, comment)
