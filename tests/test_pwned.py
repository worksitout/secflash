"""Tests for the breached-password check. Fully mocked — no network, no database.

Uses: pytest monkeypatch, app.security.pwned. Used by: pytest.
"""

import hashlib

import httpx
import pytest

from app.security import pwned


def _suffix(password: str) -> str:
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()[5:]  # noqa: S324


class _Resp:
    def __init__(self, text: str) -> None:
        self.text = text

    def raise_for_status(self) -> None:
        return None


def test_breached_password_is_detected(monkeypatch: pytest.MonkeyPatch) -> None:
    pw = "password123"
    body = f"{_suffix(pw)}:42\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\n"
    monkeypatch.setattr(pwned.httpx, "get", lambda *a, **k: _Resp(body))
    assert pwned.is_breached(pw) is True


def test_unseen_password_is_not_breached(monkeypatch: pytest.MonkeyPatch) -> None:
    body = "0123456789012345678901234567890123A:5\n"  # a different suffix
    monkeypatch.setattr(pwned.httpx, "get", lambda *a, **k: _Resp(body))
    assert pwned.is_breached("a-very-unlikely-passphrase-9931") is False


def test_padding_entry_with_zero_count_is_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    pw = "hunter2hunter2"
    body = f"{_suffix(pw)}:0\n"  # present but count 0 (padding) -> not breached
    monkeypatch.setattr(pwned.httpx, "get", lambda *a, **k: _Resp(body))
    assert pwned.is_breached(pw) is False


def test_api_error_returns_false(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*a: object, **k: object) -> _Resp:
        raise httpx.ConnectError("down")

    monkeypatch.setattr(pwned.httpx, "get", boom)
    assert pwned.is_breached("anything") is False
