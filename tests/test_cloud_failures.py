"""Tests for hosting checks that go wrong: an API answering nonsense ends as a plain failure with no
token in sight and doesn't run again at once, a check whose worker died doesn't stay "running", a
failed first check keeps the next good one quiet, and two rules on one port, two Droplets with one
name or a provider repeating itself never collapse or repeat a finding.

Uses: worker.jobs.cloud, respx, tests.test_cloud_providers. Used by: pytest.
"""

import json
import logging
from dataclasses import replace
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Alert, CloudCheck, Job
from app.services.settings import set_setting
from core.findings import FindingIn, Severity
from tests.test_cloud_providers import (
    HC,
    TOKEN,
    WORLD,
    _check,
    _do_api,
    _do_firewall,
    _droplet,
    _hetzner_api,
    _ids,
    _rule,
    _server,
)
from worker.jobs.cloud import digitalocean, hetzner, run
from worker.jobs.cloud.base import finding
from worker.queue import enqueue


@respx.mock
@pytest.mark.parametrize("answer", [None, "nope", 7, ["a list"]])
def test_an_api_answering_nonsense_is_a_plain_failure(db: Session, answer: object) -> None:
    body = json.dumps(answer).encode()
    respx.get(f"{HC}/servers").mock(return_value=httpx.Response(200, content=body))
    set_setting(db, "hetzner_token", TOKEN)
    row = _check(db)
    assert row is not None and row.status == "failed"
    assert row.error and TOKEN not in row.error
    assert row.checked_at is not None  # or every housekeeping pass would call the provider again


@respx.mock
def test_a_failure_with_the_token_in_its_text_never_shows_or_logs_it(
    db: Session, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def leaky(token: str) -> None:
        raise ValueError(f"bad answer for {token}")

    monkeypatch.setitem(run.PROVIDERS, "hetzner", replace(run.PROVIDERS["hetzner"], check=leaky))
    set_setting(db, "hetzner_token", TOKEN)
    with caplog.at_level(logging.INFO):
        row = _check(db)
    assert row is not None and row.status == "failed"
    assert TOKEN not in row.error and TOKEN not in caplog.text
    assert "ValueError" in caplog.text
    job = db.scalar(select(Job).where(Job.kind == run.KIND))
    assert job is not None and job.status == "done" and TOKEN not in (job.last_error or "")


@respx.mock
def test_a_failed_check_isnt_queued_again_on_the_next_pass(db: Session) -> None:
    respx.get(f"{HC}/servers").mock(return_value=httpx.Response(200, content=b"null"))
    set_setting(db, "hetzner_token", TOKEN)
    _check(db)
    run.queue_due_cloud_checks(db)
    waiting = select(Job).where(Job.kind == run.KIND, Job.status == "queued")
    assert db.scalar(waiting) is None


def test_a_check_whose_worker_died_stops_saying_running(db: Session) -> None:
    set_setting(db, "hetzner_token", TOKEN)
    db.add(CloudCheck(provider="hetzner", status="running", findings=[{"check_id": "kept"}]))
    db.commit()
    run.queue_due_cloud_checks(db)
    row = db.get(CloudCheck, "hetzner")
    assert row is not None and row.status == "failed" and "stopped" in row.error
    assert row.findings == [{"check_id": "kept"}]
    assert row.checked_at is not None  # it waits for its next turn, not for the next pass
    assert db.scalar(select(Job).where(Job.kind == run.KIND)) is None


def test_a_check_still_on_the_queue_keeps_saying_running(db: Session) -> None:
    set_setting(db, "hetzner_token", TOKEN)
    db.add(CloudCheck(provider="hetzner", status="running", checked_at=utcnow()))
    enqueue(db, run.KIND, {"provider": "hetzner"}, max_attempts=1)
    db.commit()
    run.queue_due_cloud_checks(db)
    row = db.get(CloudCheck, "hetzner")
    assert row is not None and row.status == "running"


def test_a_provider_repeating_a_finding_saves_it_once(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    def twice(token: str) -> tuple[list[FindingIn], dict[str, Any]]:
        one = finding("cloud.hetzner.no_firewall.a", Severity.medium, "A", "hetzner:a", "", "")
        other = finding("cloud.hetzner.no_firewall.a", Severity.medium, "A", "hetzner:b", "", "")
        return [one, one, other], {"servers": []}

    monkeypatch.setitem(run.PROVIDERS, "hetzner", replace(run.PROVIDERS["hetzner"], check=twice))
    set_setting(db, "hetzner_token", TOKEN)
    row = _check(db)
    assert row is not None and row.status == "done"
    # One per check_id and location: the same id in another place is another finding.
    assert [f["location"] for f in row.findings] == ["hetzner:a", "hetzner:b"]


@respx.mock
def test_a_failed_first_check_keeps_the_next_good_one_quiet(db: Session) -> None:
    set_setting(db, "hetzner_token", TOKEN)
    respx.get(f"{HC}/servers").mock(return_value=httpx.Response(401, json={}))
    row = _check(db)
    assert row is not None and row.status == "failed"
    _hetzner_api([_server("a", [])], [])
    row = _check(db)
    assert row is not None and row.status == "done" and row.findings
    assert db.scalar(select(Alert).where(Alert.kind == "cloud_new_issue")) is None


@respx.mock
def test_a_check_after_a_good_one_still_alerts_even_past_a_failure(db: Session) -> None:
    set_setting(db, "hetzner_token", TOKEN)
    _hetzner_api([_server("a", [9])], [{"id": 9, "name": "web", "rules": []}])
    _check(db)
    respx.get(f"{HC}/servers").mock(return_value=httpx.Response(401, json={}))
    _check(db)
    _hetzner_api([_server("a", [9]), _server("b", [])], [{"id": 9, "name": "web", "rules": []}])
    _check(db)
    assert db.scalar(select(Alert).where(Alert.kind == "cloud_new_issue")) is not None


@respx.mock
def test_two_hetzner_rules_on_one_port_are_one_finding() -> None:
    firewall = {
        "id": 9,
        "name": "web",
        "rules": [_rule("21", WORLD), _rule("20-30", WORLD)],
    }
    _hetzner_api([_server("box", [9])], [firewall])
    findings, _ = hetzner.check(TOKEN)
    ids = [f.check_id for f in findings]
    assert ids.count("cloud.hetzner.open_port.web.21") == 1


@respx.mock
def test_two_digitalocean_rules_on_one_port_are_one_finding() -> None:
    firewall = _do_firewall("web", ports="21", droplet_ids=[1])
    firewall["inbound_rules"].append(
        {"protocol": "tcp", "ports": "20-30", "sources": {"addresses": WORLD}}
    )
    firewall["inbound_rules"].append(
        {"protocol": "tcp", "ports": "all", "sources": {"addresses": WORLD}}
    )
    firewall["inbound_rules"].append(
        {"protocol": "tcp", "ports": "0", "sources": {"addresses": WORLD}}
    )
    _do_api([_droplet(1, "box")], [firewall])
    findings, _ = digitalocean.check(TOKEN)
    ids = [f.check_id for f in findings]
    assert ids.count("cloud.digitalocean.open_port.web.21") == 1
    assert ids.count("cloud.digitalocean.all_ports.web") == 1


@respx.mock
def test_two_droplets_with_one_name_keep_a_finding_each() -> None:
    _do_api([_droplet(1, "web"), _droplet(2, "web")], [])
    findings, _ = digitalocean.check(TOKEN)
    assert {"cloud.digitalocean.no_firewall.1", "cloud.digitalocean.no_firewall.2"} <= set(
        _ids(findings)
    )
