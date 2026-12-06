"""Tests for what the Coolify, Neon, Stripe and Tailscale checks share with the rest: each is a
provider with a secret setting and a daily timer, its check ids have codes and units, the plain
settings take only what they should, a new Coolify address forgets the saved token, and the checks
that need more than their token (Coolify's address, Stripe's app addresses) get it on the job
queue, with results saved and the token never kept.

Uses: worker.jobs.cloud, app.services (cloud_kinds, projects, schedules, settings), core.codes,
respx.
Used by: pytest.
"""

import socket
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy.orm import Session

from app.models import App, CloudCheck
from app.services import schedules
from app.services.cloud_kinds import with_kind
from app.services.projects import default_project
from app.services.settings import (
    PLAIN_KEYS,
    SECRET_KEYS,
    SettingInvalid,
    check_value,
    moved_host_tokens,
    set_setting,
)
from core.codes import resolve
from worker.jobs.cloud import PROVIDERS
from worker.jobs.cloud.coolify_http import VERSIONS_URL
from worker.main import run_one
from worker.queue import enqueue

NEW = ("coolify", "neon", "stripe", "tailscale")
TOKEN = "secret-token-value"


def test_each_is_a_hosting_provider_with_a_secret_and_a_timer() -> None:
    for provider in NEW:
        info = PROVIDERS[provider]
        assert info.hosting and info.secret in SECRET_KEYS
        timer = schedules.TIMERS[schedules.cloud_key(provider)]
        assert timer.label == info.name and timer.group == "hosting"
    assert {"coolify_url", "tailscale_client_id"} <= PLAIN_KEYS


@pytest.mark.parametrize(
    ("check_id", "code", "unit"),
    [
        ("cloud.coolify.public_database.d1", "SF-CLD-061", "databases"),
        ("cloud.coolify.no_https.u1", "SF-CLD-062", "apps"),
        ("cloud.coolify.no_force_https.u1", "SF-CLD-063", "apps"),
        ("cloud.coolify.build_args.u1", "SF-CLD-064", "apps"),
        ("cloud.coolify.outdated", "SF-CLD-065", ""),
        ("cloud.coolify.no_backup.d1", "SF-CLD-066", "databases"),
        ("cloud.neon.open_to_all.p1", "SF-CLD-071", "projects"),
        ("cloud.neon.branch_unprotected.p1", "SF-CLD-072", "projects"),
        ("cloud.neon.no_history.p1", "SF-CLD-073", "projects"),
        ("cloud.neon.logical_replication.p1", "SF-CLD-074", "projects"),
        ("cloud.neon.org_mfa.org-1", "SF-CLD-075", "organizations"),
        ("cloud.stripe.all_events.we_1", "SF-CLD-081", "webhook endpoints"),
        ("cloud.stripe.plain_http.we_1", "SF-CLD-082", "webhook endpoints"),
        ("cloud.stripe.test_to_app.we_1", "SF-CLD-083", "webhook endpoints"),
        ("cloud.tailscale.key_expiry_off.n1", "SF-CLD-091", "devices"),
        ("cloud.tailscale.stale_device.n1", "SF-CLD-092", "devices"),
        ("cloud.tailscale.key_expired.n1", "SF-CLD-093", "devices"),
        ("cloud.tailscale.allow_all", "SF-CLD-094", ""),
        ("cloud.tailscale.reusable_key.k1", "SF-CLD-095", "auth keys"),
    ],
)
def test_each_check_has_its_code_and_unit(check_id: str, code: str, unit: str) -> None:
    assert resolve(check_id, "security").code == code
    out = with_kind({"check_id": check_id, "category": "security", "title": "t", "location": "l"})
    assert (out["code"], out["kind_unit"]) == (code, unit)


def test_the_tailscale_client_id_and_the_coolify_address_take_only_what_they_should() -> None:
    check_value("tailscale_client_id", "k123CNTRL")
    with pytest.raises(SettingInvalid):
        check_value("tailscale_client_id", "not an id!")
    with pytest.raises(SettingInvalid):
        check_value("coolify_url", "http://coolify.example.com")
    check_value("coolify_url", "")  # empty: Coolify Cloud


def test_a_new_coolify_address_forgets_the_saved_token(db: Session) -> None:
    set_setting(db, "coolify_url", "https://old.example.com")
    set_setting(db, "coolify_token", TOKEN)
    assert moved_host_tokens(db, {"coolify_url": "https://new.example.com"}) == ["coolify_token"]
    assert moved_host_tokens(db, {"coolify_url": "https://old.example.com/"}) == []
    both = {"coolify_url": "https://new.example.com", "coolify_token": "new"}
    assert moved_host_tokens(db, both) == []


def _drain(db: Session, provider: str) -> CloudCheck:
    enqueue(db, "cloud_check", {"provider": provider}, max_attempts=1)
    db.commit()
    while run_one(db):
        pass
    db.expire_all()
    row = db.get(CloudCheck, provider)
    assert row is not None
    return row


@respx.mock
def test_coolify_runs_on_the_queue_with_its_saved_address(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = socket.getaddrinfo

    def resolve_name(name: Any, port: Any, *a: Any, **kw: Any) -> Any:
        if str(name).endswith(".example.com"):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", port or 443))]
        return real(name, port, *a, **kw)

    monkeypatch.setattr(socket, "getaddrinfo", resolve_name)
    api = "https://coolify.example.com/api/v1"
    respx.get(f"{api}/applications").mock(return_value=httpx.Response(200, json=[]))
    db_row = {"uuid": "d1", "name": "main", "is_public": True, "database_type": "x"}
    respx.get(f"{api}/databases").mock(return_value=httpx.Response(200, json=[db_row]))
    respx.get(f"{api}/servers").mock(return_value=httpx.Response(200, json=[]))
    respx.get(f"{api}/version").mock(return_value=httpx.Response(200, text="4.0.0"))
    respx.get(VERSIONS_URL).mock(
        return_value=httpx.Response(200, json={"coolify": {"v4": {"version": "4.0.0"}}})
    )
    set_setting(db, "coolify_url", "https://coolify.example.com")
    set_setting(db, "coolify_token", TOKEN)
    row = _drain(db, "coolify")
    assert row.status == "done", row.error
    assert [f["check_id"] for f in row.findings] == ["cloud.coolify.public_database.d1"]
    assert TOKEN not in str(row.findings) + str(row.data)


@respx.mock
def test_stripe_is_given_the_addresses_of_the_apps(db: Session) -> None:
    project = default_project(db)
    db.add(App(name="Shop", url="https://shop.example", host="shop.example", project_id=project.id))
    endpoint = {
        "id": "we_1",
        "url": "https://shop.example/hook",
        "enabled_events": ["a.b"],
        "livemode": False,
        "status": "enabled",
    }
    respx.get("https://api.stripe.com/v1/webhook_endpoints").mock(
        return_value=httpx.Response(200, json={"data": [endpoint], "has_more": False})
    )
    set_setting(db, "stripe_key", "rk_test_0123456789abcdef")
    row = _drain(db, "stripe")
    assert row.status == "done", row.error
    assert [f["check_id"] for f in row.findings] == ["cloud.stripe.test_to_app.we_1"]
