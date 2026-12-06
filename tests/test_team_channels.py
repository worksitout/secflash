"""Tests for the team alert channels: Slack, Discord, Teams and PagerDuty. Each one's message shape,
that a mention or link in an alert title can't ping anyone, what PagerDuty opens and resolves, and
that they follow the same channel list as every other channel.

Uses: worker.jobs.deliver, app.services (alerts, digest, settings), respx. Used by: pytest.
"""

import json

import httpx
import pytest
import respx
from sqlalchemy.orm import Session

from app.models import Alert
from app.services import digest
from app.services.alerts import CHANNELS, connected_channels, create_alert
from app.services.settings import set_setting
from worker.jobs import deliver as deliver_job
from worker.jobs.deliver import Message
from worker.main import run_one

SLACK = "https://hooks.slack.com/services/T/B/x"
DISCORD = "https://discord.com/api/webhooks/1/x"
TEAMS = "https://prod.westus.logic.azure.com/workflows/x"
PD = "https://events.pagerduty.com/v2/enqueue"


def _msg(**over: object) -> Message:
    fields: dict = {
        "title": "Disk full",
        "kind": "server_health",
        "body": "Disk full\n\nhttps://x/alerts",
        "payload": {"id": 7, "app_id": None},
        "severity": "critical",
    }
    return Message(**{**fields, **over})


def _sent(route: respx.Route) -> dict:
    return json.loads(route.calls.last.request.content)


def test_the_new_channels_are_channels() -> None:
    assert {"slack", "discord", "teams", "pagerduty"} <= set(CHANNELS)


def test_a_channel_counts_as_connected_once_its_key_is_saved(db: Session) -> None:
    assert connected_channels(db)["slack"] is False
    set_setting(db, "slack_webhook_url", SLACK)
    assert connected_channels(db)["slack"] is True


@respx.mock
def test_slack_sends_text_and_defuses_mentions(db: Session) -> None:
    route = respx.post(SLACK).mock(return_value=httpx.Response(200))
    set_setting(db, "slack_webhook_url", SLACK)
    with httpx.Client() as c:
        state = deliver_job.send_slack(db, _msg(body="<!channel> & <http://evil|click>"), c)
    assert state == "sent"
    assert _sent(route)["text"] == "&lt;!channel&gt; &amp; &lt;http://evil|click&gt;"


def test_slack_is_off_without_a_key(db: Session) -> None:
    with httpx.Client() as c:
        assert deliver_job.send_slack(db, _msg(), c) == "off"


@respx.mock
def test_discord_cuts_to_its_limit_and_allows_no_mentions(db: Session) -> None:
    route = respx.post(DISCORD).mock(return_value=httpx.Response(204))
    set_setting(db, "discord_webhook_url", DISCORD)
    with httpx.Client() as c:
        assert deliver_job.send_discord(db, _msg(body="@everyone " + "x" * 3000), c) == "sent"
    sent = _sent(route)
    assert len(sent["content"]) == 2000
    assert sent["allowed_mentions"] == {"parse": []}


@respx.mock
def test_teams_sends_an_adaptive_card(db: Session) -> None:
    route = respx.post(TEAMS).mock(return_value=httpx.Response(202))
    set_setting(db, "teams_webhook_url", TEAMS)
    with httpx.Client() as c:
        assert deliver_job.send_teams(db, _msg(), c) == "sent"
    sent = _sent(route)
    card = sent["attachments"][0]
    assert sent["type"] == "message"
    assert card["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert card["content"]["type"] == "AdaptiveCard"
    assert card["content"]["body"][0]["text"] == "Disk full"


@respx.mock
def test_pagerduty_opens_on_critical(db: Session) -> None:
    route = respx.post(PD).mock(return_value=httpx.Response(202))
    set_setting(db, "pagerduty_key", "routing-key")
    with httpx.Client() as c:
        assert deliver_job.send_pagerduty(db, _msg(), c) == "sent"
    sent = _sent(route)
    assert sent["routing_key"] == "routing-key" and sent["event_action"] == "trigger"
    assert sent["payload"]["severity"] == "critical"
    assert sent["payload"]["summary"] == "Disk full"
    assert sent["payload"]["source"] == "SecFlash"


@respx.mock
def test_pagerduty_stays_quiet_below_critical(db: Session) -> None:
    route = respx.post(PD).mock(return_value=httpx.Response(202))
    set_setting(db, "pagerduty_key", "routing-key")
    with httpx.Client() as c:
        assert deliver_job.send_pagerduty(db, _msg(severity="medium"), c) == "skipped"
    assert not route.called


@respx.mock
def test_pagerduty_resolves_the_same_incident_when_a_site_is_back(db: Session) -> None:
    route = respx.post(PD).mock(return_value=httpx.Response(202))
    set_setting(db, "pagerduty_key", "routing-key")
    with httpx.Client() as c:
        down = _msg(kind="app_down", payload={"app_id": 4}, severity="critical")
        deliver_job.send_pagerduty(db, down, c)
        first = _sent(route)
        up = _msg(kind="app_up", payload={"app_id": 4}, severity=None)
        deliver_job.send_pagerduty(db, up, c)
        second = _sent(route)
    assert first["event_action"] == "trigger" and second["event_action"] == "resolve"
    assert first["dedup_key"] == second["dedup_key"] == "secflash-app-4"


@respx.mock
def test_pagerduty_resolves_a_server_that_is_back(db: Session) -> None:
    route = respx.post(PD).mock(return_value=httpx.Response(202))
    set_setting(db, "pagerduty_key", "routing-key")
    with httpx.Client() as c:
        deliver_job.send_pagerduty(db, _msg(kind="server_down", title="Box is down"), c)
        first = _sent(route)
        deliver_job.send_pagerduty(
            db, _msg(kind="server_up", title="Box is back up", severity=None), c
        )
        second = _sent(route)
    assert second["event_action"] == "resolve"
    assert first["dedup_key"] == second["dedup_key"] == "secflash-server-Box"


@respx.mock
def test_an_alert_reaches_a_team_channel_through_the_queue(db: Session) -> None:
    route = respx.post(SLACK).mock(return_value=httpx.Response(200))
    set_setting(db, "slack_webhook_url", SLACK)
    alert = create_alert(db, "server_health", "box: Disk / is 96% full", severity="critical")
    db.commit()
    while run_one(db):
        pass
    db.refresh(alert)
    assert route.called
    assert db.get(Alert, alert.id).delivery["slack"] == "sent"


def test_the_digest_can_go_to_chat_but_never_pages_anyone() -> None:
    assert {"slack", "discord", "teams"} <= set(digest.DIGEST_CHANNELS)
    assert "pagerduty" not in digest.DIGEST_CHANNELS


def test_saving_a_digest_on_pagerduty_is_refused(db: Session) -> None:
    with pytest.raises(digest.DigestInvalid):
        digest.save_config(
            db,
            {"enabled": True, "day": 0, "hour": 9, "tz": "", "channels": ["pagerduty"]},
        )
