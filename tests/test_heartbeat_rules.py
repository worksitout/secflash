"""Tests for the heartbeat rules that need no database: the state from pings and timing (no ping
yet, up, late, down by a missed ping, a failure or an unfinished start, paused, resumed), the
duration words, whether SECFLASH_BASE_URL can be reached from other machines, the per-address
ping limit, and the token hidden in uvicorn's access log.

Uses: app.services.heartbeats, app.models.Heartbeat, core.logs. Used by: pytest.
"""

import logging
from datetime import UTC, datetime, timedelta

import pytest

from app.models import Heartbeat
from app.services import heartbeats as hb
from core import logs

NOW = datetime(2026, 11, 27, 12, 0, tzinfo=UTC)


def _hb(**kw: object) -> Heartbeat:
    fields: dict[str, object] = {"every_minutes": 60, "grace_minutes": 10, "paused": False}
    fields.update(kw)
    return Heartbeat(name="Nightly backup", project_id=1, token_hash="x", **fields)


def _ago(minutes: float) -> datetime:
    return NOW - timedelta(minutes=minutes)


def test_no_ping_yet_never_alerts_however_long_it_waits() -> None:
    assert hb.status(_hb(), NOW).state == "new"


@pytest.mark.parametrize(
    ("minutes_since_ping", "state"),
    [(5, "up"), (59, "up"), (60, "late"), (69, "late"), (70, "down"), (500, "down")],
)
def test_up_late_and_down_by_the_clock(minutes_since_ping: int, state: str) -> None:
    st = hb.status(_hb(last_ping_at=_ago(minutes_since_ping)), NOW)
    assert st.state == state
    assert st.due_at == _ago(minutes_since_ping - 60)
    if state == "down":
        assert st.reason == "missed"
        assert st.down_at == _ago(minutes_since_ping - 70)


def test_a_failure_is_down_at_once_and_a_later_success_clears_it() -> None:
    st = hb.status(_hb(last_ping_at=_ago(30), last_fail_at=_ago(1)), NOW)
    assert (st.state, st.reason) == ("down", "failed")
    assert hb.status(_hb(last_ping_at=_ago(1), last_fail_at=_ago(30)), NOW).state == "up"


def test_a_start_with_no_success_is_down_after_the_grace() -> None:
    running = _hb(last_ping_at=_ago(50), last_start_at=_ago(5))
    assert hb.status(running, NOW).state == "up"
    stuck = _hb(last_ping_at=_ago(50), last_start_at=_ago(11))
    assert (hb.status(stuck, NOW).state, hb.status(stuck, NOW).reason) == ("down", "unfinished")
    finished = _hb(last_ping_at=_ago(1), last_start_at=_ago(11))
    assert hb.status(finished, NOW).state == "up"


def test_paused_is_paused_whatever_the_pings() -> None:
    assert hb.status(_hb(paused=True, last_ping_at=_ago(900)), NOW).state == "paused"


def test_resumed_waits_for_a_new_ping() -> None:
    resumed = _hb(last_ping_at=_ago(900), last_fail_at=_ago(800), resumed_at=_ago(2))
    assert hb.status(resumed, NOW).state == "new"
    pinged = _hb(last_ping_at=_ago(1), resumed_at=_ago(2))
    assert hb.status(pinged, NOW).state == "up"


@pytest.mark.parametrize(
    ("minutes", "words"),
    [(1, "1 minute"), (45, "45 minutes"), (60, "1 hour"), (150, "2 hours"), (2880, "2 days")],
)
def test_span(minutes: int, words: str) -> None:
    assert hb.span(minutes) == words


@pytest.mark.parametrize(
    ("url", "ok"),
    [
        ("https://secflash.example.com", True),
        ("https://203.0.113.9", False),  # documentation range: not global
        ("https://8.8.8.8", True),
        ("http://localhost:3007", False),
        ("http://127.0.0.1:3007", False),
        ("https://secflash.localhost", False),
        ("https://box.lan", False),
        ("http://192.168.1.20", False),
        ("http://web", False),
    ],
)
def test_reachable(url: str, ok: bool) -> None:
    assert hb.reachable(url) is ok


def test_ping_limit_counts_per_address_per_minute() -> None:
    limit = hb.PingLimit(per_minute=3)
    assert all(limit.allow("198.51.100.1", now=60.0) for _ in range(3))
    assert not limit.allow("198.51.100.1", now=61.0)
    assert limit.allow("198.51.100.2", now=61.0)  # another address has its own count
    assert limit.allow("198.51.100.1", now=120.0)  # a new minute


def test_ping_limit_counts_an_ipv6_slash_64_as_one() -> None:
    limit = hb.PingLimit(per_minute=1)
    assert limit.allow("2001:db8:1:2::1", now=0.0)
    assert not limit.allow("2001:db8:1:2::ffff", now=0.0)
    assert limit.allow("2001:db8:1:3::1", now=0.0)


def test_tokens_are_long_random_and_only_hashed() -> None:
    a, b = hb.new_token(), hb.new_token()
    assert a != b and a.startswith("hb_") and len(a) >= 35
    assert hb.TOKEN_RE.fullmatch(a)
    assert hb.hash_token(a) != a and len(hb.hash_token(a)) == 64


@pytest.mark.parametrize(
    ("path", "shown"),
    [
        ("/api/hb/hb_secretTOKENvalue123456", "/api/hb/[token]"),
        ("/api/hb/hb_secretTOKENvalue123456/fail", "/api/hb/[token]/fail"),
        ("/api/hooks/deploy/7/abcdefabcdef", "/api/hooks/deploy/7/[token]"),
        ("/api/heartbeats", "/api/heartbeats"),
    ],
)
def test_the_token_never_reaches_the_access_log(path: str, shown: str) -> None:
    logs.hide_secret_paths()
    logs.hide_secret_paths()  # twice adds one filter
    access = logging.getLogger("uvicorn.access")
    assert sum(isinstance(f, logs._HideSecretPaths) for f in access.filters) == 1
    record = logging.LogRecord(
        "uvicorn.access",
        logging.INFO,
        "",
        0,
        '%s - "%s %s HTTP/%s" %d',
        ("203.0.113.5:1234", "GET", path, "1.1", 200),
        None,
    )
    for f in access.filters:
        f.filter(record)
    assert record.getMessage() == f'203.0.113.5:1234 - "GET {shown} HTTP/1.1" 200'
