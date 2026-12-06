"""Tests for what the Netlify, Render, Fly.io, Railway and Firebase checks share with the rest:
each is a provider with a secret setting and a daily timer, its check ids have codes and units,
the Firebase setting only takes a key file, and one of them runs on the job queue like the older
ones (results saved, the address that isn't an app noted, the token never kept).

Uses: worker.jobs.cloud, app.services (cloud_kinds, schedules, settings), core.codes, respx.
Used by: pytest.
"""

import httpx
import pytest
import respx
from sqlalchemy.orm import Session

from app.models import CloudCheck
from app.services import schedules
from app.services.cloud_kinds import with_kind
from app.services.settings import SECRET_KEYS, SettingInvalid, check_value, set_setting
from core.codes import resolve
from worker.jobs.cloud import PROVIDERS
from worker.main import run_one
from worker.queue import enqueue

NEW = ("netlify", "render", "fly", "railway", "firebase")
TOKEN = "secret-token-value"


def test_each_is_a_hosting_provider_with_a_secret_and_a_timer() -> None:
    for provider in NEW:
        info = PROVIDERS[provider]
        assert info.hosting and info.secret in SECRET_KEYS
        timer = schedules.TIMERS[schedules.cloud_key(provider)]
        assert timer.label == info.name and timer.group == "hosting"


@pytest.mark.parametrize(
    ("check_id", "code", "unit"),
    [
        ("cloud.netlify.no_force_https.shop", "SF-CLD-011", "sites"),
        ("cloud.render.postgres_open.dpg-1", "SF-CLD-021", "Postgres databases"),
        ("cloud.render.keyvalue_open.red-1", "SF-CLD-022", "Key Value instances"),
        ("cloud.fly.http_not_forced.shop", "SF-CLD-031", "apps"),
        ("cloud.railway.public_database.svc-1", "SF-CLD-041", "services"),
        ("cloud.firebase.rules_open.firestore", "SF-CLD-051", "sets of rules"),
        ("cloud.firebase.rules_open.storage.demo.appspot.com", "SF-CLD-051", "sets of rules"),
        ("cloud.firebase.rules_expired.firestore", "SF-CLD-052", "sets of rules"),
        ("cloud.firebase.anonymous_signin", "SF-CLD-053", ""),
        ("cloud.firebase.email_enumeration", "SF-CLD-054", ""),
    ],
)
def test_each_check_has_its_code_and_unit(check_id: str, code: str, unit: str) -> None:
    assert resolve(check_id, "security").code == code
    out = with_kind({"check_id": check_id, "category": "security", "title": "t", "location": "l"})
    assert (out["code"], out["kind_unit"]) == (code, unit)


def test_the_firebase_setting_only_takes_a_key_file() -> None:
    with pytest.raises(SettingInvalid) as error:
        check_value("firebase_key", "AIzaSy-an-api-key-not-a-file")
    assert "service account key" in str(error.value) and "AIzaSy" not in str(error.value)
    check_value("firebase_key", "")  # clearing it is always allowed


@respx.mock
def test_a_new_provider_runs_on_the_queue_like_the_others(db: Session) -> None:
    site = {
        "id": "s1",
        "name": "shop",
        "custom_domain": "shop.example",
        "domain_aliases": [],
        "force_ssl": False,
    }
    respx.get("https://api.netlify.com/api/v1/sites").mock(
        return_value=httpx.Response(200, json=[site])
    )
    set_setting(db, "netlify_token", TOKEN)
    enqueue(db, "cloud_check", {"provider": "netlify"}, max_attempts=1)
    db.commit()
    while run_one(db):
        pass
    db.expire_all()
    row = db.get(CloudCheck, "netlify")
    assert row is not None and row.status == "done"
    assert {f["check_id"] for f in row.findings} == {
        "cloud.netlify.no_force_https.shop",
        "cloud.found.not_in_secflash.netlify.shop.example",
    }
    assert TOKEN not in str(row.findings) + str(row.data)
