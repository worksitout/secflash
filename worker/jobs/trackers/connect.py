"""Opens the Linear, Jira, Plane or Asana backend from the saved settings; a missing or unusable
setting is a plain error, so a key cleared after an app turned the sync on just shows as a
stopped sync.

Uses: app.services.settings, core.jira_site, core.service_urls,
worker.jobs.trackers (base, jira, linear, plane, asana).
Used by: worker.jobs.github_issues, app.services.integrations.
"""

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy.orm import Session

from app.services.settings import get_setting
from core.jira_site import JiraSiteInvalid, clean_project, clean_site
from core.service_urls import ServiceUrlInvalid, clean_plane_url
from worker.jobs.trackers import asana, jira, linear, plane
from worker.jobs.trackers.asana import Asana
from worker.jobs.trackers.base import TrackerError
from worker.jobs.trackers.jira import Jira
from worker.jobs.trackers.linear import Linear
from worker.jobs.trackers.plane import Plane


@contextmanager
def open_tracker(db: Session, tracker: str) -> Iterator[Linear | Jira | Plane | Asana]:
    if tracker == "linear":
        key, team = get_setting(db, "linear_api_key"), get_setting(db, "linear_team_id")
        if not key or not team:
            raise TrackerError("Connect Linear first: Integrations → Linear.")
        with linear.client(key) as c:
            yield Linear(c, team)
        return
    if tracker == "plane":
        key, workspace = get_setting(db, "plane_api_key"), get_setting(db, "plane_workspace")
        project = get_setting(db, "plane_project")
        if not (key and workspace and project):
            raise TrackerError("Connect Plane first: Integrations → Plane.")
        try:
            api = clean_plane_url(get_setting(db, "plane_url"))
        except ServiceUrlInvalid as exc:
            raise TrackerError(str(exc)) from exc
        with plane.client(api, key) as c:
            yield Plane(c, api, workspace, project)
        return
    if tracker == "asana":
        token, project = get_setting(db, "asana_token"), get_setting(db, "asana_project_id")
        if not (token and project):
            raise TrackerError("Connect Asana first: Integrations → Asana.")
        with asana.client(token) as c:
            yield Asana(c, project)
        return
    if tracker != "jira":
        raise TrackerError(f"Unknown issue tracker: {tracker}.")
    token, email = get_setting(db, "jira_api_token"), get_setting(db, "jira_email")
    site, project = get_setting(db, "jira_site"), get_setting(db, "jira_project_key")
    if not (token and email and site and project):
        raise TrackerError("Connect Jira first: Integrations → Jira.")
    try:
        site, project = clean_site(site), clean_project(project)
    except JiraSiteInvalid as exc:
        raise TrackerError(str(exc)) from exc
    with jira.client(jira.cloud_id(site), email, token) as c:
        yield Jira(c, site, project, get_setting(db, "jira_issue_type"))
