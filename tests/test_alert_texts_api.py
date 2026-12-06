"""Alerts → Message text with a database: saving, resetting one and all, the API's permissions
(members read, admins change) and its Activity entries, and an admin's text reaching a new alert
and the message a channel gets (the link into SecFlash still last, Slack's escaping unchanged).

Uses: app.services (alert_texts, server_audits, alerts), app.models, worker.jobs (channels,
deliver), tests.helpers. Used by: pytest.
"""

import httpx
import respx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, Event, Server
from app.services import alert_texts as at
from app.services.server_audits import uptime_alert
from app.services.settings import get_setting, set_setting
from tests.helpers import invite_user
from tests.test_alert_rules_api import _admin
from worker.jobs import channels
from worker.jobs.deliver import alert_message


def _server(db: Session) -> Server:
    server = Server(name="box", host="203.0.113.9")
    db.add(server)
    db.flush()
    return server


def _rows(out: dict) -> dict[str, dict]:
    return {m["id"]: m for g in out["groups"] for m in g["messages"]}


def test_save_stores_only_what_differs_and_reset_brings_the_default_back(db: Session) -> None:
    assert at.save(db, "server_down", "DOWN: {server}", "{host} stopped answering.")
    assert get_setting(db, at.SETTING) == '{"server_down": {"title": "DOWN: {server}"}}'
    assert at.render(db, "server_down", server="box", host="h") == (
        "DOWN: box",
        "h stopped answering.",
    )
    assert not at.save(db, "server_down", "DOWN: {server}", "{host} stopped answering.")
    assert at.reset(db, "server_down")
    assert at.render(db, "server_down", server="box", host="h")[0] == "box is down"
    assert get_setting(db, at.SETTING) == ""


def test_saving_the_default_text_stores_nothing(db: Session) -> None:
    at.save(db, "app_up", "{app} is back up", "")
    assert get_setting(db, at.SETTING) == ""


def test_reset_all(db: Session) -> None:
    at.save(db, "app_up", "UP {app}", "")
    at.save(db, "test", "Ping", "Hello")
    assert at.reset_all(db) == 2
    assert at.render(db, "app_up", app="shop") == ("shop is back up", "")


def test_an_admins_text_reaches_the_alert_and_its_message(db: Session) -> None:
    server = _server(db)
    at.save(db, "server_down", "<b>DOWN</b> {server}", "Host {host} is quiet.")
    uptime_alert(db, server, "triggered")
    alert = db.scalar(select(Alert).where(Alert.kind == "server_down"))
    assert alert is not None
    assert (alert.title, alert.message) == ("<b>DOWN</b> box", "Host 203.0.113.9 is quiet.")
    msg = alert_message(db, alert)
    assert msg.body.startswith("<b>DOWN</b> box\n\nHost 203.0.113.9 is quiet.")
    assert msg.body.endswith(f"/servers/{server.id}")  # the fixed link stays last


@respx.mock
def test_slack_escapes_an_admins_text_like_the_default(db: Session) -> None:
    hook = "https://hooks.slack.com/services/T/B/x"
    route = respx.post(hook).mock(return_value=httpx.Response(200))
    set_setting(db, "slack_webhook_url", hook)
    msg = channels.Message("<!channel> box", "server_down", "<!channel> box\n\nlink", {})
    with httpx.Client() as c:
        channels.send_slack(db, msg, c)
    assert b"&lt;!channel&gt; box" in route.calls.last.request.content


def test_a_reworded_server_title_still_resolves_its_page(db: Session) -> None:
    server = _server(db)
    at.save(db, "server_down", "DOWN: {server}", "")
    at.save(db, "server_up", "UP AGAIN: {server}", "")
    uptime_alert(db, server, "triggered")
    uptime_alert(db, server, "resolved")
    down, up = db.scalars(select(Alert).order_by(Alert.id))
    keys = {channels.dedup_key(alert_message(db, a)) for a in (down, up)}
    assert keys == {f"secflash-server-{server.id}"}


def test_members_read_and_admins_change(db: Session) -> None:
    admin = _admin()
    member, _ = invite_user(admin)
    got = member.get("/api/alerts/texts")
    assert got.status_code == 200
    rows = _rows(got.json())
    assert len(rows) == len(at.ENTRIES) and not any(r["custom"] for r in rows.values())
    assert rows["app_up"]["preview_title"] == "Harbor Shop is back up"
    body = {"title": "UP {app}", "message": ""}
    assert member.put("/api/alerts/texts/app_up", json=body).status_code == 403
    assert member.post("/api/alerts/texts/app_up/reset").status_code == 403
    assert member.post("/api/alerts/texts/reset").status_code == 403

    saved = admin.put("/api/alerts/texts/app_up", json=body)
    assert saved.status_code == 200
    row = _rows(saved.json())["app_up"]
    assert row["custom"] and row["title"] == "UP {app}" and row["preview_title"] == "UP Harbor Shop"
    assert row["default_title"] == "{app} is back up"
    logged = db.scalars(select(Event).where(Event.kind == "settings_changed")).all()
    assert logged[-1].message == "Alert message text changed: App back up"
    assert logged[-1].user_id is not None and "@" not in logged[-1].user_name

    one = admin.post("/api/alerts/texts/app_up/reset")
    assert not _rows(one.json())["app_up"]["custom"]
    admin.put("/api/alerts/texts/app_up", json=body)
    every = admin.post("/api/alerts/texts/reset")
    assert not any(r["custom"] for r in _rows(every.json()).values())


def test_the_api_refuses_bad_text_in_words(db: Session) -> None:
    admin = _admin()
    bad = admin.put("/api/alerts/texts/app_up", json={"title": "Up {who}", "message": ""})
    assert bad.status_code == 422
    assert "Unknown placeholder {who}" in bad.json()["detail"]
    gone = admin.put("/api/alerts/texts/app_up", json={"title": "Back up", "message": ""})
    assert "{app} must stay" in gone.json()["detail"]
    assert admin.put("/api/alerts/texts/nope", json={"title": "x"}).status_code == 404
    assert get_setting(db, at.SETTING) == ""


def test_a_reworded_test_alert_is_still_the_last_test(db: Session) -> None:
    from app.services import alert_tests
    from app.services.alerts import DRILL, create_alert

    at.save(db, "test", "Ping from SecFlash", "Hello.")
    made = alert_tests.send_now(db)
    create_alert(db, DRILL, "Alert drill", "This is a drill.")  # an old drill's row
    assert made.title == "Ping from SecFlash"
    last = alert_tests.last_test(db)
    assert last is not None and last.id == made.id
