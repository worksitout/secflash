"""Tests for Integrations: the Google key test (each Google error explained, the
key never echoed), the heartbeat test, the heartbeat moving into Gatus's config, and the
migration that splits the old single webhook into separate channels.

Uses: app.services.integrations, worker.jobs.uptime, alembic, respx. Used by: pytest.
"""

import os

import httpx
import respx
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.security.crypto import encrypt
from app.services.settings import get_setting, is_set
from tests.helpers import client, setup_admin
from worker.jobs.speed import CRUX_URL, PSI_URL
from worker.jobs.uptime import build_config

KEY = "AIzaTESTKEY"


def _google_error(code: int, reason: str, message: str = "nope") -> httpx.Response:
    detail = {"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": reason}
    return httpx.Response(
        code, json={"error": {"code": code, "message": message, "details": [detail]}}
    )


@respx.mock
def test_google_key_works(db: Session) -> None:
    c = client()
    setup_admin(c)
    assert c.post("/api/integrations/google/test").json()["message"] == "Save a key first."
    c.put("/api/settings", json={"google_api_key": KEY})
    # Without a page address PageSpeed answers 400 once the key and API are fine.
    respx.get(PSI_URL).mock(return_value=_google_error(400, "", "Invalid value for url"))
    respx.post(CRUX_URL).mock(return_value=httpx.Response(200, json={"record": {}}))
    r = c.post("/api/integrations/google/test").json()
    assert r["ok"] is True and [ch["ok"] for ch in r["checks"]] == [True, True]


@respx.mock
def test_google_key_problems_are_explained(db: Session) -> None:
    c = client()
    setup_admin(c)
    c.put("/api/settings", json={"google_api_key": KEY})
    respx.get(PSI_URL).mock(return_value=_google_error(400, "API_KEY_INVALID"))
    respx.post(CRUX_URL).mock(return_value=_google_error(403, "SERVICE_DISABLED"))
    r = c.post("/api/integrations/google/test")
    body = r.json()
    assert body["ok"] is False
    psi, crux = body["checks"]
    assert "isn't valid" in psi["message"]
    assert "chromeuxreport.googleapis.com" in crux["message"]  # the link to turn it on
    assert KEY not in r.text


@respx.mock
def test_heartbeat_test_and_gatus_config(db: Session) -> None:
    c = client()
    setup_admin(c)
    ping = "https://hc-ping.com/1f2e3d"
    assert c.post("/api/integrations/heartbeat/test").json()["ok"] is False
    c.put("/api/settings", json={"heartbeat_url": ping})
    assert c.get("/api/settings").json()["secrets_set"]["heartbeat_url"] is True
    respx.get(ping).mock(return_value=httpx.Response(200, text="OK"))
    assert c.post("/api/integrations/heartbeat/test").json()["ok"] is True
    cfg = build_config([], heartbeat_url=get_setting(db, "heartbeat_url"))
    beat = next(e for e in cfg["endpoints"] if e["name"] == "heartbeat")
    assert beat["url"] == ping and beat["interval"] == "5m"


def test_heartbeat_inside_the_server_is_refused(db: Session) -> None:
    c = client()
    setup_admin(c)
    c.put("/api/settings", json={"heartbeat_url": "http://127.0.0.1:5678/webhook"})
    r = c.post("/api/integrations/heartbeat/test").json()
    assert r["ok"] is False and "inside this server" in r["message"]


def _alembic() -> Config:
    cfg = Config(os.path.join(os.path.dirname(__file__), "..", "alembic.ini"))
    cfg.set_main_option(
        "script_location", os.path.join(os.path.dirname(__file__), "..", "api", "migrations")
    )
    return cfg


def _old_webhook(db: Session, url: str, kind: str) -> None:
    """Go back to before the split, store the old single webhook, then migrate again."""
    db.commit()
    cfg = _alembic()
    command.downgrade(cfg, "0003")
    try:
        with db.get_bind().begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO settings (key, value, is_secret, updated_at) VALUES "
                    "('webhook_url', :v, true, now()), ('webhook_kind', :k, false, now())"
                ),
                {"v": encrypt(url), "k": kind},
            )
    finally:
        command.upgrade(cfg, "head")
    db.expire_all()


def test_migration_moves_old_ntfy_webhook_to_its_channel(db: Session) -> None:
    _old_webhook(db, "https://ntfy.sh/old-topic", "ntfy")
    assert get_setting(db, "ntfy_url") == "https://ntfy.sh/old-topic"
    assert not is_set(db, "webhook_url") and not is_set(db, "webhook_kind")


def test_migration_keeps_a_plain_json_webhook(db: Session) -> None:
    _old_webhook(db, "https://hooks.example/x", "json")
    assert get_setting(db, "webhook_url") == "https://hooks.example/x"
    assert not is_set(db, "ntfy_url") and not is_set(db, "webhook_kind")
