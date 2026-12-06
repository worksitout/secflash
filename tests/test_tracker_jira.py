"""Tests for the Jira backend of the issues sync, against a fake API: new, fixed, came back and
ignored; a bad token is a plain error; a workflow with no way forward doesn't stop the sync; no
evidence or secret reaches a ticket and site text stays text; Jira's site check.
Uses: respx, tests.tracker_fakes, core.jira_site, worker.jobs.trackers. Used by: pytest.
"""

import base64
import json
from collections.abc import Iterator

import httpx
import pytest
import respx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import GithubIssue
from app.services.settings import SettingInvalid, check_value, set_setting
from core.jira_site import JiraSiteInvalid, clean_project, clean_site
from tests.tracker_fakes import (
    EVIDENCE,
    JIRA,
    JIRA_TOKEN,
    SECRET_VALUE,
    SITE,
    FakeJira,
    add_finding,
    add_secret_finding,
    jira_settings,
    last_sync,
    node_texts,
    sync_issues,
    tracked_app,
    tracker_issue,
    transition,
)
from worker.jobs.trackers.base import TrackerError
from worker.jobs.trackers.connect import open_tracker


@pytest.fixture
def jira() -> Iterator[FakeJira]:
    with respx.mock(assert_all_called=False) as router:
        yield FakeJira(router)


def test_jira_new_fixed_came_back_and_ignored(db: Session, jira: FakeJira) -> None:
    app = tracked_app(db, "jira")
    f = add_finding(db, app)
    sync_issues(db, app)
    issue = jira.issues["1001"]
    assert issue["project"] == {"key": "SEC"}
    assert issue["issuetype"] == {"name": "Task"}
    assert issue["labels"] == ["secflash"]
    assert issue["description"]["type"] == "doc" and issue["description"]["version"] == 1
    kinds = [n["type"] for n in issue["description"]["content"]]
    assert {"paragraph", "heading", "orderedList"} <= set(kinds)
    m = tracker_issue(db, f)
    assert (m.tracker, m.repo, m.ref, m.key, m.number) == (
        "jira",
        "acme.atlassian.net/SEC",
        "1001",
        "SEC-1",
        1,
    )
    assert m.url == f"{SITE}/browse/SEC-1"
    wanted = base64.b64encode(f"me@acme.example:{JIRA_TOKEN}".encode()).decode()
    assert jira.auth == {f"Basic {wanted}"}
    assert jira.site_auth == [None]  # the typed address never gets the credentials

    f.status = "fixed"
    db.commit()
    sync_issues(db, app)
    assert issue["moved"] == ["3"]
    assert "Fixed in SecFlash" in node_texts(issue["comments"][-1])[0]

    f.status = "open"
    db.commit()
    sync_issues(db, app)
    assert issue["moved"] == ["3", "1"]
    assert tracker_issue(db, f).state == "open"

    f.status = "ignored"
    db.commit()
    sync_issues(db, app)
    assert issue["moved"] == ["3", "1", "4"]  # Won't do, not Done
    assert tracker_issue(db, f).closed_reason == "ignored"


def test_jira_bad_token_is_a_plain_error(db: Session, jira: FakeJira) -> None:
    app = tracked_app(db, "jira")
    add_finding(db, app)
    jira.status = 401
    sync_issues(db, app)
    error = last_sync(db, app)["error"]
    assert "Jira refused the email or token (HTTP 401)" in error
    assert "read:jira-work and write:jira-work" in error
    assert JIRA_TOKEN not in error
    assert db.scalar(select(GithubIssue)) is None


def test_jira_project_it_cant_see_leaves_issues_alone(db: Session, jira: FakeJira) -> None:
    app = tracked_app(db, "jira")
    f = add_finding(db, app)
    sync_issues(db, app)
    f.status = "fixed"
    db.commit()
    jira.status = 404
    sync_issues(db, app)
    assert "can't see Jira project SEC" in last_sync(db, app)["error"]
    assert tracker_issue(db, f).state == "open"  # not marked gone


def test_jira_workflow_with_no_way_forward_doesnt_stop_the_rest(
    db: Session, jira: FakeJira
) -> None:
    app = tracked_app(db, "jira")
    f = add_finding(db, app)
    sync_issues(db, app)
    f.status = "fixed"
    db.commit()
    jira.transitions = [transition("1", "To Do", "10")]
    add_finding(db, app, 2)
    sync_issues(db, app)
    last = last_sync(db, app)
    assert "no way to move SEC-1" in last["error"]
    assert last["opened"] == 1 and last["waiting"] == 1
    assert tracker_issue(db, f).state == "open"  # tried again next time


def test_jira_project_without_labels_still_opens(db: Session, jira: FakeJira) -> None:
    app = tracked_app(db, "jira")
    add_finding(db, app)
    jira.create_error = {"labels": "Field 'labels' cannot be set."}
    sync_issues(db, app)
    assert "labels" not in jira.issues["1001"]


def test_jira_required_field_names_it_without_its_message(db: Session, jira: FakeJira) -> None:
    app = tracked_app(db, "jira")
    add_finding(db, app)
    jira.create_error = {"customfield_1": f"Value {EVIDENCE} refused", "issuetype": "Nope"}
    sync_issues(db, app)
    error = last_sync(db, app)["error"]
    assert "customfield_1" in error and "issuetype" in error and EVIDENCE not in error


def test_no_evidence_or_secret_reaches_jira(db: Session, jira: FakeJira) -> None:
    app = tracked_app(db, "jira")
    add_secret_finding(db, app)
    sync_issues(db, app)
    sent = json.dumps(jira.issues["1001"], ensure_ascii=False)
    assert SECRET_VALUE not in sent and EVIDENCE not in sent
    assert JIRA_TOKEN not in sent
    assert "The value itself stays in SecFlash." in node_texts(jira.issues["1001"]["description"])


def test_site_text_in_jira_stays_text(db: Session, jira: FakeJira) -> None:
    app = tracked_app(db, "jira")
    add_finding(db, app, title="[x](https://evil.example) *bold* @admin")
    sync_issues(db, app)
    doc = jira.issues["1001"]["description"]
    assert '"link"' not in json.dumps(doc)  # SECFLASH_BASE_URL is local in tests
    assert any("[x](https://evil.example)" in t for t in node_texts(doc))
    assert not any("\\[" in t for t in node_texts(doc))  # no Markdown escapes in a plain text node


@pytest.mark.parametrize(
    "bad",
    [
        "http://acme.atlassian.net",
        "https://acme.atlassian.net/jira",
        "https://acme.atlassian.net?x=1",
        "https://acme.atlassian.net#x",
        "https://acme.atlassian.net:8443",
        "https://user@acme.atlassian.net",
        "https://acme.atlassian.net@evil.example",
        "https://evil.example/acme.atlassian.net",
        "https://evilatlassian.net",
        "https://atlassian.net",
        "https://a.b.atlassian.net",
        "https://acme.atlassian.net.evil.example",
        "https://acme.atlassian.com",
        "https://-acme.atlassian.net",
        "https://acme.atlassian.net\\@evil.example",
        "acme.atlassian.net",
        "",
    ],
)
def test_jira_site_rejects_other_hosts(bad: str) -> None:
    with pytest.raises(JiraSiteInvalid):
        clean_site(bad)
    if bad:
        with pytest.raises(SettingInvalid):
            check_value("jira_site", bad)


def test_jira_site_and_project_clean_up() -> None:
    assert clean_site(" https://Acme.atlassian.net/ ") == SITE
    assert clean_project("sec") == "SEC"
    with pytest.raises(JiraSiteInvalid):
        clean_project("../issue")


def test_jira_site_saved_badly_never_gets_a_request(db: Session) -> None:
    set_setting(db, "jira_api_token", JIRA_TOKEN)
    set_setting(db, "jira_site", "https://evil.example")
    set_setting(db, "jira_email", "me@acme.example")
    set_setting(db, "jira_project_key", "SEC")
    with respx.mock(assert_all_called=False) as router:
        with pytest.raises(TrackerError), open_tracker(db, "jira"):
            pass
        assert not router.calls


def test_jira_site_redirect_is_not_followed(db: Session) -> None:
    jira_settings(db)
    with respx.mock(assert_all_called=False) as router:
        tenant = router.get(f"{SITE}/_edge/tenant_info").mock(
            return_value=httpx.Response(302, headers={"location": "https://evil.example/"})
        )
        evil = router.get("https://evil.example/")
        with pytest.raises(TrackerError, match="answer like a Jira"), open_tracker(db, "jira"):
            pass
        assert tenant.called and not evil.called


def test_jira_api_redirect_is_a_plain_error(db: Session) -> None:
    with respx.mock(assert_all_called=False) as router:
        fake = FakeJira(router)
        router.get(f"{JIRA}/project/SEC").mock(
            return_value=httpx.Response(302, headers={"location": "https://evil.example/"})
        )
        evil = router.get("https://evil.example/")
        app = tracked_app(db, "jira")
        add_finding(db, app)
        sync_issues(db, app)
        assert "redirect" in last_sync(db, app)["error"]
        assert not evil.called and not fake.issues
