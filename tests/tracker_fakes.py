"""Fakes for the tracker tests: fake Linear and Jira APIs on respx, with the helpers that make a
tracked app, its findings and a sync.
Uses: respx, httpx, app.models, worker.jobs.github_issues. Used by: the tracker tests.
"""

import json
import re
from typing import Any

import httpx
import respx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, Finding, GithubIssue
from app.services.projects import default_project
from app.services.settings import set_setting
from worker.jobs.github_issues import run_github_issues

LINEAR_KEY = "lin_api_SECRETKEY123"
JIRA_TOKEN = "ATATTSECRETTOKEN123"
SITE = "https://acme.atlassian.net"
CLOUD = "11111111-2222-3333-4444-555555555555"
JIRA = f"https://api.atlassian.com/ex/jira/{CLOUD}/rest/api/3"
TEAM = "team-uuid-1"
SECRET_VALUE = "sk_live_51ABCDEFGHIJKLMNOPQRSTUVWX"
EVIDENCE = "EVIDENCE-MARKER-9921"


class FakeLinear:
    """Just enough of Linear's GraphQL API: teams, a team's states, issues and comments."""

    STATES = [
        {"id": "st-done", "type": "completed", "position": 3},
        {"id": "st-cancel", "type": "canceled", "position": 4},
        {"id": "st-back", "type": "backlog", "position": 1},
        {"id": "st-todo", "type": "unstarted", "position": 2},
    ]

    def __init__(self, router: respx.Router) -> None:
        self.issues: dict[str, dict[str, Any]] = {}
        self.auth: set[str] = set()
        self.refuse: dict[str, Any] | None = None  # answer every call with this
        self.moves: list[str] = []
        router.post("https://api.linear.app/graphql").mock(side_effect=self._call)

    def _call(self, request: httpx.Request) -> httpx.Response:
        self.auth.add(request.headers["authorization"])
        if self.refuse:
            return httpx.Response(self.refuse["status"], json=self.refuse["body"])
        sent = json.loads(request.content)
        q, v = sent["query"], sent["variables"]
        if "teams(" in q:
            data: dict[str, Any] = {
                "teams": {"nodes": [{"id": TEAM, "key": "ENG", "name": "Engineering"}]}
            }
        elif "team(id" in q:
            data = {"team": {"states": {"nodes": self.STATES}}}
        elif "issueCreate" in q:
            n = len(self.issues) + 1
            self.issues[f"lin-{n}"] = {**v["input"], "state": "st-back", "comments": []}
            data = {
                "issueCreate": {
                    "success": True,
                    "issue": {
                        "id": f"lin-{n}",
                        "identifier": f"ENG-{n}",
                        "number": n,
                        "url": f"https://linear.app/acme/issue/ENG-{n}",
                    },
                }
            }
        elif "issueUpdate" in q:
            self.issues[v["id"]]["state"] = v["state"]
            self.moves.append(v["state"])
            data = {"issueUpdate": {"success": True}}
        elif "commentCreate" in q:
            self.issues[v["input"]["issueId"]]["comments"].append(v["input"]["body"])
            data = {"commentCreate": {"success": True}}
        else:
            it = self.issues.get(v["id"])
            if it is None:
                return httpx.Response(
                    400,
                    json={
                        "errors": [
                            {
                                "message": "Entity not found: Issue",
                                "extensions": {"code": "INPUT_ERROR"},
                            }
                        ]
                    },
                )
            kind = next(s["type"] for s in self.STATES if s["id"] == it["state"])
            data = {"issue": {"id": v["id"], "trashed": False, "state": {"type": kind}}}
        return httpx.Response(200, json={"data": data})


STATUS = {"10": "new", "20": "indeterminate", "30": "done", "40": "done"}


def transition(tid: str, name: str, status: str) -> dict[str, Any]:
    return {"id": tid, "name": name, "to": {"statusCategory": {"key": STATUS[status]}}}


class FakeJira:
    """Just enough of Jira: tenant_info on the site, the rest on Atlassian's gateway."""

    def __init__(self, router: respx.Router) -> None:
        self.issues: dict[str, dict[str, Any]] = {}
        self.auth: set[str] = set()
        self.site_auth: list[str | None] = []
        self.transitions = [
            transition("1", "To Do", "10"),
            transition("3", "Done", "30"),
            transition("4", "Won't do", "40"),
        ]
        self.status = 200
        self.create_error: dict[str, Any] | None = None
        router.get(f"{SITE}/_edge/tenant_info").mock(side_effect=self._tenant)
        router.get(f"{JIRA}/project/SEC").mock(side_effect=self._project)
        router.post(f"{JIRA}/issue").mock(side_effect=self._create)
        issue = rf"^{re.escape(JIRA)}/issue/(?P<i>\d+)"
        router.route(method="GET", url__regex=issue + r"\?fields=status$").mock(
            side_effect=self._get
        )
        router.route(method="GET", url__regex=issue + "/transitions$").mock(
            side_effect=self._options
        )
        router.route(method="POST", url__regex=issue + "/transitions$").mock(side_effect=self._move)
        router.route(method="POST", url__regex=issue + "/comment$").mock(side_effect=self._comment)

    def _tenant(self, request: httpx.Request) -> httpx.Response:
        self.site_auth.append(request.headers.get("authorization"))
        return httpx.Response(200, json={"cloudId": CLOUD})

    def _project(self, request: httpx.Request) -> httpx.Response:
        self.auth.add(request.headers["authorization"])
        if self.status != 200:
            return httpx.Response(self.status, json={"message": "Unauthorized"})
        return httpx.Response(200, json={"key": "SEC"})

    def _create(self, request: httpx.Request) -> httpx.Response:
        fields = json.loads(request.content)["fields"]
        refused = self.create_error
        if refused is not None and ("labels" not in refused or "labels" in fields):
            return httpx.Response(400, json={"errors": refused})
        n = len(self.issues) + 1
        self.issues[str(1000 + n)] = {**fields, "status": "10", "comments": []}
        return httpx.Response(
            201, json={"id": str(1000 + n), "key": f"SEC-{n}", "self": f"{JIRA}/issue/{1000 + n}"}
        )

    def _get(self, request: httpx.Request, i: str) -> httpx.Response:
        it = self.issues.get(i)
        if it is None:
            return httpx.Response(404, json={})
        category = {"key": STATUS[it["status"]]}
        return httpx.Response(200, json={"fields": {"status": {"statusCategory": category}}})

    def _options(self, request: httpx.Request, i: str) -> httpx.Response:
        return httpx.Response(200, json={"transitions": self.transitions})

    def _move(self, request: httpx.Request, i: str) -> httpx.Response:
        tid = json.loads(request.content)["transition"]["id"]
        self.issues[i]["status"] = {"1": "10", "3": "30", "4": "40"}[tid]
        self.issues[i].setdefault("moved", []).append(tid)
        return httpx.Response(204)

    def _comment(self, request: httpx.Request, i: str) -> httpx.Response:
        self.issues[i]["comments"].append(json.loads(request.content)["body"])
        return httpx.Response(201, json={})


def linear_settings(db: Session) -> None:
    set_setting(db, "linear_api_key", LINEAR_KEY)
    set_setting(db, "linear_team_id", "eng")


def jira_settings(db: Session) -> None:
    set_setting(db, "jira_api_token", JIRA_TOKEN)
    set_setting(db, "jira_site", SITE)
    set_setting(db, "jira_email", "me@acme.example")
    set_setting(db, "jira_project_key", "SEC")


def tracked_app(db: Session, tracker: str, **kw: Any) -> App:
    (linear_settings if tracker == "linear" else jira_settings)(db)
    app = App(
        name="Shop",
        url="https://shop.example",
        host="shop.example",
        project_id=default_project(db).id,
        github_issues=True,
        issue_tracker=tracker,
        **kw,
    )
    db.add(app)
    db.commit()
    return app


def add_finding(db: Session, app: App, n: int = 1, **kw: Any) -> Finding:
    fields: dict[str, Any] = {
        "source": "headers",
        "check_id": "headers.csp_missing",
        "category": "security",
        "severity": "critical",
        "title": f"Content-Security-Policy header is missing {n}",
        "location": f"https://shop.example/page{n}",
        "summary": "Without it, injected scripts run freely.",
        "evidence": {"header": EVIDENCE},
        "fix": "Add a Content-Security-Policy header.",
        "status": "open",
    }
    fields.update(kw)
    f = Finding(app_id=app.id, fingerprint=f"fp-{app.id}-{n}", **fields)
    db.add(f)
    db.commit()
    return f


def sync_issues(db: Session, app: App) -> None:
    run_github_issues(db, {"app_id": app.id})
    db.expire_all()


def tracker_issue(db: Session, f: Finding) -> GithubIssue:
    m = db.scalar(select(GithubIssue).where(GithubIssue.finding_id == f.id))
    assert m is not None
    return m


def last_sync(db: Session, app: App) -> dict[str, Any]:
    fresh = db.get(App, app.id)
    assert fresh is not None and fresh.github_issues_last is not None
    return fresh.github_issues_last


def node_texts(node: Any) -> list[str]:
    """Every text node of an Atlassian document."""
    if isinstance(node, dict):
        return ([node["text"]] if "text" in node else []) + node_texts(node.get("content", []))
    return [t for child in node for t in node_texts(child)] if isinstance(node, list) else []


def add_secret_finding(db: Session, app: App) -> Finding:
    return add_finding(
        db,
        app,
        check_id="keys.stripe",
        title=f"Secret key in public JS: Stripe {SECRET_VALUE}",
        summary=f"Found {SECRET_VALUE}",
        location=f"https://shop.example/app.js#{SECRET_VALUE}",
        evidence={"value": SECRET_VALUE, "marker": EVIDENCE},
    )
