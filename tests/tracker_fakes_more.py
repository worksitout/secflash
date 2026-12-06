"""Fakes for the Plane and Asana tracker tests: just enough of each API on respx, shaped from
their reference docs (developers.plane.so, developers.asana.com), and a tracked app for each.
Uses: respx, httpx, app.models, app.services (projects, settings). Used by: test_tracker_plane,
test_tracker_asana.
"""

import json
import re
from typing import Any

import httpx
import respx
from sqlalchemy.orm import Session

from app.models import App
from app.services.projects import default_project
from app.services.settings import set_setting

PLANE_KEY = "plane_api_SECRETKEY123"
PLANE_API = "https://api.plane.so/api/v1/workspaces/acme"
PROJECT_ID = "6f0c2f1e-1111-4222-8333-944444444444"
ASANA_TOKEN = "2/1200/SECRETASANATOKEN"
ASANA = "https://app.asana.com/api/1.0"
ASANA_PROJECT = "1205000000000001"


class FakePlane:
    """Projects, states, work items and comments of one workspace."""

    STATES = [
        {"id": "s-done", "name": "Done", "group": "completed", "sequence": 4},
        {"id": "s-cancel", "name": "Cancelled", "group": "cancelled", "sequence": 5},
        {"id": "s-back", "name": "Backlog", "group": "backlog", "sequence": 1},
        {"id": "s-todo", "name": "Todo", "group": "unstarted", "sequence": 2},
    ]

    def __init__(self, router: respx.Router, api: str = PLANE_API) -> None:
        self.items: dict[str, dict[str, Any]] = {}
        self.keys: set[str] = set()
        self.status = 200
        base = re.escape(api)
        router.get(f"{api}/projects/").mock(side_effect=self._projects)
        router.get(f"{api}/projects/{PROJECT_ID}/states/").mock(side_effect=self._states)
        router.post(f"{api}/projects/{PROJECT_ID}/work-items/").mock(side_effect=self._create)
        item = rf"^{base}/projects/{PROJECT_ID}/work-items/(?P<i>[\w-]+)/"
        router.route(method="GET", url__regex=item + "$").mock(side_effect=self._get)
        router.route(method="PATCH", url__regex=item + "$").mock(side_effect=self._patch)
        router.route(method="POST", url__regex=item + "comments/$").mock(side_effect=self._comment)

    def _seen(self, request: httpx.Request) -> httpx.Response | None:
        self.keys.add(request.headers.get("x-api-key", ""))
        return httpx.Response(self.status, json={}) if self.status != 200 else None

    def _projects(self, request: httpx.Request) -> httpx.Response:
        refused = self._seen(request)
        if refused:
            return refused
        project = {"id": PROJECT_ID, "identifier": "SEC", "name": "Security"}
        return httpx.Response(200, json={"results": [project], "next_cursor": None})

    def _states(self, request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"results": self.STATES})

    def _create(self, request: httpx.Request) -> httpx.Response:
        sent = json.loads(request.content)
        n = len(self.items) + 1
        iid = f"wi-{n}"
        self.items[iid] = {**sent, "state": "s-back", "comments": [], "moves": []}
        return httpx.Response(201, json={"id": iid, "sequence_id": n, "name": sent["name"]})

    def _get(self, request: httpx.Request, i: str) -> httpx.Response:
        it = self.items.get(i)
        if it is None:
            return httpx.Response(404, json={"error": "not found"})
        return httpx.Response(200, json={"id": i, "state": it["state"]})

    def _patch(self, request: httpx.Request, i: str) -> httpx.Response:
        state = json.loads(request.content)["state"]
        self.items[i]["state"] = state
        self.items[i]["moves"].append(state)
        return httpx.Response(200, json={"id": i, "state": state})

    def _comment(self, request: httpx.Request, i: str) -> httpx.Response:
        self.items[i]["comments"].append(json.loads(request.content)["comment_html"])
        return httpx.Response(201, json={"id": "c"})


class FakeAsana:
    """One project, its tasks and their comments (stories)."""

    def __init__(self, router: respx.Router) -> None:
        self.tasks: dict[str, dict[str, Any]] = {}
        self.auth: set[str] = set()
        self.project_status = 200
        self.refuse_html = False
        router.get(f"{ASANA}/projects/{ASANA_PROJECT}").mock(side_effect=self._project)
        router.post(f"{ASANA}/tasks").mock(side_effect=self._create)
        task = rf"^{re.escape(ASANA)}/tasks/(?P<t>\d+)"
        router.route(method="GET", url__regex=task + r"(\?.*)?$").mock(side_effect=self._get)
        router.route(method="PUT", url__regex=task + "$").mock(side_effect=self._put)
        router.route(method="POST", url__regex=task + "/stories$").mock(side_effect=self._story)

    def _project(self, request: httpx.Request) -> httpx.Response:
        self.auth.add(request.headers["authorization"])
        if self.project_status != 200:
            return httpx.Response(self.project_status, json={"errors": [{"message": "x"}]})
        return httpx.Response(200, json={"data": {"name": "Security", "archived": False}})

    def _create(self, request: httpx.Request) -> httpx.Response:
        data = json.loads(request.content)["data"]
        if self.refuse_html and "html_notes" in data:
            return httpx.Response(400, json={"errors": [{"message": "XML is invalid"}]})
        gid = str(1300000000000000 + len(self.tasks) + 1)
        self.tasks[gid] = {**data, "completed": False, "stories": [], "changes": []}
        url = f"https://app.asana.com/1/99/project/{ASANA_PROJECT}/task/{gid}"
        return httpx.Response(201, json={"data": {"gid": gid, "permalink_url": url}})

    def _get(self, request: httpx.Request, t: str) -> httpx.Response:
        it = self.tasks.get(t)
        if it is None:
            return httpx.Response(404, json={"errors": [{"message": "Unknown object"}]})
        return httpx.Response(200, json={"data": {"gid": t, "completed": it["completed"]}})

    def _put(self, request: httpx.Request, t: str) -> httpx.Response:
        done = json.loads(request.content)["data"]["completed"]
        self.tasks[t]["completed"] = done
        self.tasks[t]["changes"].append(done)
        return httpx.Response(200, json={"data": {"gid": t, "completed": done}})

    def _story(self, request: httpx.Request, t: str) -> httpx.Response:
        self.tasks[t]["stories"].append(json.loads(request.content)["data"]["text"])
        return httpx.Response(201, json={"data": {"gid": "1"}})


def plane_settings(db: Session, project: str = "sec") -> None:
    set_setting(db, "plane_api_key", PLANE_KEY)
    set_setting(db, "plane_workspace", "acme")
    set_setting(db, "plane_project", project)


def asana_settings(db: Session) -> None:
    set_setting(db, "asana_token", ASANA_TOKEN)
    set_setting(db, "asana_project_id", ASANA_PROJECT)


def tracked(db: Session, tracker: str) -> App:
    (plane_settings if tracker == "plane" else asana_settings)(db)
    app = App(
        name="Shop",
        url="https://shop.example",
        host="shop.example",
        project_id=default_project(db).id,
        github_issues=True,
        issue_tracker=tracker,
    )
    db.add(app)
    db.commit()
    return app
