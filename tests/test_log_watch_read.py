"""Tests for host-audit's log watch against fake log files: how sshd lines and wtmp and btmp
records are counted, what each threshold lets through, that a normal busy day gives nothing, that
no log line or user name is in what leaves, that a box whose logins can't be read says so, and
that the service only runs the events look when asked for by name.

Uses: infra/host-audit (logins, logwatch, events, control), tests.event_watch_helpers.
Used by: pytest.
"""

import json
import threading
from datetime import UTC, datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest

from tests.event_watch_helpers import (
    ATTACKER,
    AUTH,
    BTMP,
    HOME,
    OFFICE,
    T0,
    TYPED,
    WTMP,
    accepted,
    add,
    burst,
    failed,
    load,
    put,
    sshd,
    utmp,
)

NOW = (T0 + timedelta(minutes=5)).timestamp()
AT = "2026-11-10 12:00 UTC"


@pytest.fixture
def logins() -> Any:
    return load("logins")


@pytest.fixture
def logwatch() -> Any:
    return load("logwatch")


def _look(logwatch: Any, host: Path, memory: dict[str, Any] | None = None) -> Any:
    return logwatch.collect(host, memory or {}, NOW)


def test_a_connection_is_counted_by_its_tries_not_by_its_lines(logins: Any) -> None:
    lines = (
        sshd(T0, f"Invalid user admin from {ATTACKER} port 1001")
        + sshd(T0, f"Failed password for invalid user admin from {ATTACKER} port 1001 ssh2")
        + sshd(T0, f"Failed password for invalid user admin from {ATTACKER} port 1001 ssh2")
        + sshd(T0, f"Connection closed by invalid user admin {ATTACKER} port 1001 [preauth]")
        # Keys only: no "Failed" line, the try shows as an unknown user and a closed connection.
        + sshd(T0, f"Invalid user test from {ATTACKER} port 1002")
        + sshd(T0, f"Connection closed by invalid user test {ATTACKER} port 1002 [preauth]")
        + sshd(T0, f"Disconnected from authenticating user root {ATTACKER} port 1003 [preauth]")
        # Not a login try: an uptime check, PAM's own line, another program.
        + sshd(T0, f"Connection closed by {OFFICE} port 1004 [preauth]")
        + sshd(T0, f"pam_unix(sshd:auth): authentication failure; rhost={ATTACKER} user=root")
        + b"Nov 10 12:00:00 box sudo[1]: Failed password for root from 192.0.2.99 port 1 ssh2\n"
    )
    found = logins.from_sshd(lines.decode(), UTC, NOW)
    assert [(seen.address, seen.ok, seen.user) for seen in found] == [
        (ATTACKER, False, "admin"),
        (ATTACKER, False, "admin"),
        (ATTACKER, False, "test"),
        (ATTACKER, False, "root"),
    ]
    assert {seen.at for seen in found} == {T0.timestamp()}


def test_the_address_is_read_from_where_sshd_wrote_it(logins: Any) -> None:
    forged = f"x from {OFFICE} port 22"  # a user name made to look like sshd's own words
    lines = sshd(T0, f"Invalid user {forged} from {ATTACKER} port 1001") + sshd(
        T0, f"Failed password for invalid user Accepted password for root from {ATTACKER} port 7"
    )
    found = logins.from_sshd(lines.decode(), UTC, NOW)
    assert [(seen.address, seen.ok) for seen in found] == [(ATTACKER, False), (ATTACKER, False)]


def test_a_login_says_who_how_and_when_in_both_time_formats(logins: Any) -> None:
    berlin = timezone(timedelta(hours=1))
    lines = (
        accepted(T0, HOME, "root", "publickey")
        + b"2026-11-10T13:00:00.123456+01:00 box sshd-session[9]: "
        + f"Accepted password for alice from {OFFICE} port 50000 ssh2\n".encode()
        + sshd(T0.replace(month=12, day=31), f"Accepted password for alice from {OFFICE} port 5")
    )
    root, alice, last_year = logins.from_sshd(lines.decode(), berlin, NOW)
    assert (root.address, root.ok, root.root, root.how) == (HOME, True, True, " with a key")
    assert root.at == T0.timestamp() - 3600  # the line has no zone: it is the box's own time
    assert (alice.root, alice.how, int(alice.at)) == (False, " with a password", T0.timestamp())
    assert datetime.fromtimestamp(last_year.at, UTC).year == 2025  # a December line in January


@pytest.mark.parametrize("machine", ["x86_64", "aarch64"])
def test_wtmp_and_btmp_records_are_read_in_both_layouts(logins: Any, machine: str) -> None:
    layout = logins.utmp_format(machine)
    assert layout.size == {"x86_64": 384, "aarch64": 400}[machine]
    wtmp = (
        utmp(layout, T0, HOME, "root")
        + utmp(layout, T0, "2001:db8::7", "alice")
        + utmp(layout, T0, HOME, "alice", kind=8)  # a logout
        + bytes(layout.pack(7, 1, b"tty1", b"1", b"root", b"", 0, 0, 0, 0, 0, bytes(16)))
    )
    got_in = logins.from_utmp(wtmp, True, layout)
    assert [(seen.address, seen.root, seen.user) for seen in got_in] == [
        (HOME, True, ""),
        ("2001:db8::7", False, ""),
    ]
    assert got_in[0].at == T0.timestamp()
    (tried,) = logins.from_utmp(utmp(layout, T0, ATTACKER, TYPED, kind=6), False, layout)
    assert (tried.address, tried.ok, tried.user) == (ATTACKER, False, TYPED)


def test_a_burst_is_one_item_with_the_address_and_the_count(tmp_path: Path, logwatch: Any) -> None:
    put(tmp_path, AUTH, burst(T0, ATTACKER, 25) + burst(T0, OFFICE, 21))
    parts, _ = _look(logwatch, tmp_path)
    assert parts["login_burst"] == {"ssh": {"address": ATTACKER, "count": 25, "minutes": 10}}
    assert parts["login_spray"] == {} and parts["login_after_burst"] == {}


def test_tries_spread_over_a_day_are_not_a_burst(tmp_path: Path, logwatch: Any) -> None:
    slow = b"".join(failed(T0 - timedelta(minutes=40 * i), ATTACKER) for i in range(30))
    put(tmp_path, AUTH, slow)
    assert _look(logwatch, tmp_path)[0]["login_burst"] == {}


def test_many_user_names_from_one_address_is_spraying(tmp_path: Path, logwatch: Any) -> None:
    names = [TYPED, *(f"user{i}" for i in range(11))]
    put(
        tmp_path,
        AUTH,
        b"".join(failed(T0, ATTACKER, name, 2000 + i) for i, name in enumerate(names)),
    )
    parts, _ = _look(logwatch, tmp_path)
    assert parts["login_spray"] == {
        "ssh": {"address": ATTACKER, "count": 12, "minutes": 10, "names": 12}
    }
    assert parts["login_burst"] == {}


def test_logins_are_kept_by_address_and_root_apart(tmp_path: Path, logwatch: Any) -> None:
    lines = (
        accepted(T0, HOME, "root")
        + accepted(T0, OFFICE, "alice", "password")
        + accepted(T0, "2001:db8:1:2:aaaa::1", "alice")
    )
    put(tmp_path, AUTH, lines)
    parts, _ = _look(logwatch, tmp_path)
    assert parts["root_logins"] == {HOME: {"address": HOME, "how": " with a key", "at": AT}}
    assert parts["logins"] == {
        OFFICE: {"address": OFFICE, "how": " with a password", "at": AT},
        # A home's machines change the end of their address every day: the network is the item.
        "2001:db8:1:2::/64": {"address": "2001:db8:1:2:aaaa::1", "how": " with a key", "at": AT},
    }


def test_a_login_after_many_failed_tries_even_across_looks(tmp_path: Path, logwatch: Any) -> None:
    put(tmp_path, AUTH, burst(T0, ATTACKER, 8))
    parts, memory = _look(logwatch, tmp_path)
    assert parts["login_after_burst"] == {} and memory["tried"] == {
        ATTACKER: [8, T0.replace(second=7).timestamp()]
    }
    later = T0 + timedelta(minutes=3)
    add(tmp_path, AUTH, burst(later, ATTACKER, 2) + accepted(later.replace(second=30), ATTACKER))
    parts, memory = _look(logwatch, tmp_path, memory)
    assert parts["login_after_burst"] == {
        ATTACKER: {
            "address": ATTACKER,
            "count": 10,
            "how": " with a key",
            "at": "2026-11-10 12:03 UTC",
        }
    }
    assert parts["login_burst"] == {}  # ten tries are below the burst


def test_a_normal_busy_day_gives_nothing(tmp_path: Path, logwatch: Any) -> None:
    """Background guessing from many addresses, someone mistyping and then getting in, a failing
    script that stops, and an uptime check: no burst, no spray, no login after tries."""
    bots = b"".join(
        failed(T0, f"203.0.113.{i}", f"name{j}", 3000 + 10 * i + j)
        for i in range(1, 60)
        for j in range(4)
    )
    mistyped = burst(T0, HOME, 5, "alice") + accepted(T0.replace(minute=2), HOME)
    script = burst(T0, OFFICE, 9, "deploy")
    checks = b"".join(
        sshd(T0, f"Connection closed by {OFFICE} port {i} [preauth]") for i in range(99)
    )
    put(tmp_path, AUTH, bots + mistyped + script + checks)
    parts, _ = _look(logwatch, tmp_path)
    assert parts["login_burst"] == parts["login_spray"] == parts["login_after_burst"] == {}
    assert parts["log_shrunk"] == {} and set(parts["logins"]) == {HOME}


def test_tries_an_hour_before_a_login_no_longer_count(tmp_path: Path, logwatch: Any) -> None:
    lines = burst(T0 - timedelta(hours=2), OFFICE, 15) + accepted(T0, OFFICE)
    put(tmp_path, AUTH, lines)
    assert _look(logwatch, tmp_path)[0]["login_after_burst"] == {}


def test_only_new_lines_count_and_a_rotated_file_is_not_replayed(
    tmp_path: Path, logwatch: Any
) -> None:
    log = put(tmp_path, AUTH, burst(T0, ATTACKER, 25))
    first, memory = _look(logwatch, tmp_path)
    assert first["login_burst"]
    again, memory = _look(logwatch, tmp_path, memory)
    assert again["login_burst"] == {} and again["log_shrunk"] == {}
    log.rename(log.with_name("auth.log.1"))
    put(tmp_path, AUTH, accepted(T0, HOME))
    rotated, _ = _look(logwatch, tmp_path, memory)
    assert rotated["login_burst"] == {} and rotated["log_shrunk"] == {}
    assert set(rotated["logins"]) == {HOME}


def test_a_log_that_got_shorter_is_named(tmp_path: Path, logwatch: Any, logins: Any) -> None:
    put(tmp_path, AUTH, accepted(T0, HOME) + accepted(T0, ATTACKER))
    wtmp = put(tmp_path, WTMP, utmp(logins.utmp_format(), T0, HOME, "alice") * 2)
    _, memory = _look(logwatch, tmp_path)
    put(tmp_path, AUTH, accepted(T0, HOME))  # the attacker's line is gone
    wtmp.write_bytes(wtmp.read_bytes()[: logins.utmp_format().size])
    parts, memory = _look(logwatch, tmp_path, memory)
    assert parts["log_shrunk"] == {"/var/log/auth.log": "", "/var/log/wtmp": ""}
    assert parts["logins"] == {}  # what is left was read before
    assert _look(logwatch, tmp_path, memory)[0]["log_shrunk"] == {}


def test_a_box_with_wtmp_and_btmp_only_is_still_read(
    tmp_path: Path, logwatch: Any, logins: Any
) -> None:
    layout = logins.utmp_format()
    put(tmp_path, WTMP, utmp(layout, T0, HOME, "root"))
    tries = (utmp(layout, T0, ATTACKER, f"name{i}", kind=6) for i in range(22))
    put(tmp_path, BTMP, b"".join(tries))
    parts, _ = _look(logwatch, tmp_path)
    assert set(parts["root_logins"]) == {HOME} and parts["root_logins"][HOME]["how"] == ""
    assert parts["login_spray"]["ssh"]["names"] == 22


def test_red_hats_log_name_is_read_too(tmp_path: Path, logwatch: Any) -> None:
    put(tmp_path, "var/log/secure", burst(T0, ATTACKER, 20))
    assert _look(logwatch, tmp_path)[0]["login_burst"]["ssh"]["count"] == 20


@pytest.mark.parametrize("journal", ["nothing", "wtmpdb", "unreadable"])
def test_a_box_whose_logins_cannot_be_read_says_so(
    tmp_path: Path, logins: Any, journal: str
) -> None:
    events = load("events")
    host, proc = tmp_path / "host", tmp_path / "proc"
    if journal == "wtmpdb":  # Debian 13: wtmp is there but sshd no longer writes it
        put(host, WTMP, utmp(logins.utmp_format(), T0, HOME, "root"))
        put(host, "var/lib/wtmpdb/wtmp.db", b"")
    if journal == "unreadable":
        (host / AUTH).mkdir(parents=True)
    before = {"version": events.VERSION, "since": 1.0, "logins": {"marks": {"x": 1}}}
    out = events.collect(host, proc, before, NOW)
    part = out["parts"]["logins"]
    assert part["ok"] is False and out["memory"]["logins"] == before["logins"]
    assert ("rsyslog" in part["why"]) == (journal != "unreadable")
    assert not any(name.startswith(("login_", "root_", "log_")) for name in out["parts"])


def test_no_log_line_and_no_user_name_leaves(tmp_path: Path, logins: Any) -> None:
    events = load("events")
    host = tmp_path / "host"
    names = [TYPED, *(f"{TYPED}{i}" for i in range(30))]
    lines = b"".join(failed(T0, ATTACKER, name, 2000 + i) for i, name in enumerate(names))
    lines += sshd(T0, f"Invalid user {TYPED} from {OFFICE} port 9") + accepted(
        T0, ATTACKER, "alice"
    )
    put(host, AUTH, lines + burst(T0, OFFICE, 30, "deploy") + accepted(T0, HOME, "root"))
    put(host, BTMP, utmp(logins.utmp_format(), T0, ATTACKER, TYPED, kind=6))
    out = events.collect(host, tmp_path / "proc", {}, NOW)
    parts = out["parts"]
    assert parts["login_spray"]["items"] and parts["login_burst"]["items"]
    assert parts["login_after_burst"]["items"] and parts["root_logins"]["items"]
    text = json.dumps(out)
    for secret in (TYPED, "alice", "deploy", "Failed password", "sshd", "Invalid user"):
        assert secret not in text, secret
    assert set(out["memory"]["logins"]) == {"marks", "tried", "root_keys"}


def test_the_service_runs_the_events_look_only_when_named_and_hands_it_the_memory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    control, events = load("control"), load("events")
    assert "events" in control.RESUMING and "events" not in control.TOOLS
    assert "events" not in control.RUNNERS
    monkeypatch.setattr(control, "TOKEN", "t0ken")
    monkeypatch.setattr(control, "HOST", tmp_path / "host")
    monkeypatch.setattr(control, "PROC", tmp_path / "proc")
    server = ThreadingHTTPServer(("127.0.0.1", 0), control.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}/run"
    try:
        memory = {"events": "not the memory"}, {"version": events.VERSION, "since": 12.0}
        for sent in memory:
            body = {"tools": ["events"], "memory": sent}
            answer = httpx.post(url, json=body, headers={"Authorization": "Bearer t0ken"})
            kept = answer.json()["events"]["memory"]
            assert (kept["since"] == 12.0) == (sent.get("since") == 12.0)
        assert httpx.post(url, json={"tools": ["events"]}).status_code == 401
    finally:
        server.shutdown()
        server.server_close()


KEY = "ED25519 SHA256:n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg"
OTHER_KEY = "RSA SHA256:2Yc1b6tXrQxkTnP8n1v0aZ3yJmEo9uWl5dHsKfGiRbA"


def key_login(when: datetime, address: str, key: str) -> bytes:
    return sshd(when, f"Accepted publickey for root from {address} port 50000 ssh2: {key}")


def test_root_with_a_key_it_used_before_from_a_new_address_is_kept_apart(
    tmp_path: Path, logwatch: Any
) -> None:
    put(tmp_path, AUTH, key_login(T0, HOME, KEY))
    parts, memory = _look(logwatch, tmp_path)
    assert set(parts["root_logins"]) == {HOME} and parts["root_logins_known_key"] == {}
    assert memory["root_keys"] == [KEY]

    put(tmp_path, AUTH, key_login(T0, HOME, KEY) + key_login(T0, OFFICE, KEY))
    parts, memory = _look(logwatch, tmp_path, memory)
    assert parts["root_logins"] == {}
    assert set(parts["root_logins_known_key"]) == {OFFICE}
    assert memory["root_keys"] == [KEY]


def test_root_with_a_new_key_or_a_password_is_still_the_worst_case(
    tmp_path: Path, logwatch: Any
) -> None:
    put(tmp_path, AUTH, key_login(T0, HOME, KEY))
    _, memory = _look(logwatch, tmp_path)
    more = (
        key_login(T0, HOME, KEY)
        + key_login(T0, ATTACKER, OTHER_KEY)
        + accepted(T0, OFFICE, "root", "password")
    )
    put(tmp_path, AUTH, more)
    parts, memory = _look(logwatch, tmp_path, memory)
    assert set(parts["root_logins"]) == {ATTACKER, OFFICE}
    assert parts["root_logins_known_key"] == {}
    assert memory["root_keys"] == [KEY, OTHER_KEY]
