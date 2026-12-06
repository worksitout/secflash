"""Tests for the Email card's Security setting: STARTTLS, SSL/TLS and None each talk to the mail
server the way they say, installs from before the setting keep what the port implied, and the
settings API refuses values it can't take.

Uses: worker.jobs.deliver, app.services.settings, unittest.mock (no real mail server).
Used by: pytest.
"""

from typing import Any
from unittest import mock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.services.settings import set_setting, smtp_security
from tests.helpers import client, setup_admin
from worker.jobs.deliver import deliver


def _setup(c: TestClient, **extra: str) -> int:
    body = {
        "smtp_host": "smtp.example",
        "smtp_user": "u",
        "smtp_password": "p",
        "alert_email_to": "me@example.com",
        **extra,
    }
    assert c.put("/api/settings", json=body).status_code == 200
    return int(c.post("/api/alerts/test?channel=email").json()["id"])


def _send(db: Session, alert_id: int) -> tuple[Any, Any]:
    with mock.patch("smtplib.SMTP") as plain, mock.patch("smtplib.SMTP_SSL") as wrapped:
        assert deliver(db, alert_id, only="email")["email"] == "sent"
    return plain, wrapped


@pytest.mark.parametrize(
    ("security", "port", "uses_ssl", "starttls"),
    [
        ("starttls", "587", False, True),
        ("ssl", "465", True, False),
        ("none", "25", False, False),
        # The saved choice wins over the port.
        ("starttls", "465", False, True),
        ("ssl", "2465", True, False),
    ],
)
def test_security_modes(
    db: Session, security: str, port: str, uses_ssl: bool, starttls: bool
) -> None:
    c = client()
    setup_admin(c)
    alert_id = _setup(c, smtp_security=security, smtp_port=port)
    plain, wrapped = _send(db, alert_id)
    used = wrapped if uses_ssl else plain
    other = plain if uses_ssl else wrapped
    assert used.call_count == 1 and other.call_count == 0
    assert used.call_args.args == ("smtp.example", int(port))
    session = used.return_value.__enter__.return_value
    assert session.starttls.called is starttls
    session.login.assert_called_once_with("u", "p")
    session.send_message.assert_called_once()


@pytest.mark.parametrize(
    ("port", "expected"), [("465", "ssl"), ("587", "starttls"), ("", "starttls")]
)
def test_old_installs_keep_what_the_port_meant(db: Session, port: str, expected: str) -> None:
    set_setting(db, "smtp_port", port)
    assert smtp_security(db) == expected


def test_settings_refuse_unknown_security_and_bad_ports(db: Session) -> None:
    c = client()
    setup_admin(c)
    r = c.put("/api/settings", json={"smtp_security": "tls1.0"})
    assert r.status_code == 400 and "starttls" in r.json()["detail"]
    assert c.put("/api/settings", json={"smtp_port": "99999"}).status_code == 400
    ok = c.put("/api/settings", json={"smtp_security": "ssl", "smtp_provider": "resend"})
    assert ok.status_code == 200
    assert ok.json()["values"]["smtp_security"] == "ssl"
    assert ok.json()["values"]["smtp_provider"] == "resend"
    # Empty clears it back to "from the port".
    assert c.put("/api/settings", json={"smtp_security": ""}).status_code == 200
