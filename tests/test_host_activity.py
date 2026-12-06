"""Tests for host-audit's look at load and traffic against a fake /proc: a process pinning a core
for three looks is named with its container and a shorter job never is, a spike in bytes sent
needs days of history and survives a backup, an outbound connection counts only once it has been
open a while, and no command line, environment or payload is read.

Uses: infra/host-audit (procs, traffic, events), tests.event_watch_helpers. Used by: pytest.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from tests.event_watch_helpers import (
    APP_ID,
    KTHREAD,
    TYPED,
    connection,
    container,
    load,
    net_dev,
    process,
    sockets,
    stat,
)
from tests.host_watch_helpers import listen, write

LOOK = 300  # seconds between two looks
MB = 1024**2
# Real public addresses: the ranges kept for examples don't count as public.
C2, API = "45.33.32.156", "151.101.1.69"


@pytest.fixture
def procs() -> Any:
    return load("procs")


@pytest.fixture
def traffic() -> Any:
    return load("traffic")


@pytest.fixture
def box(tmp_path: Path) -> tuple[Path, Path]:
    """A box that has been up for 1000 seconds, with one container named app."""
    host, proc = tmp_path / "host", tmp_path / "proc"
    container(host, APP_ID, "app")
    write(proc, "uptime", "1000.00 900.00\n")
    process(proc, 1, "systemd", 5.0, started=0.0)
    return host, proc


def _looks(
    procs: Any, box: tuple[Path, Path], busy: dict[int, tuple[str, str, list[float]]]
) -> list[Any]:
    """The pinned items of each look. `busy` is pid -> (name, container id, CPU seconds used
    during each look)."""
    host, proc = box
    memory: dict[str, Any] = {}
    used = dict.fromkeys(busy, 2.0)
    out = []
    for n in range(len(next(iter(busy.values()))[2]) + 1):
        write(proc, "uptime", f"{1000 + n * LOOK}.00 0.00\n")
        for pid, (name, cid, spent) in busy.items():
            used[pid] += spent[n - 1] if n else 0.0
            process(proc, pid, name, used[pid], container=cid)
        items, memory = procs.cpu(procs.scan(host, proc), memory)
        out.append(items)
    return out


def test_a_process_pinning_a_core_for_three_looks_is_named_with_its_container(
    procs: Any, box: tuple[Path, Path]
) -> None:
    pinned = [LOOK * 1.9] * 4  # a miner on two cores
    first, second, third, fourth, fifth = _looks(procs, box, {70: ("xmrig", APP_ID, pinned)})
    assert first == second == third == {}
    assert fourth == {
        "xmrig in the container app": {
            "name": "xmrig",
            "where": "in the container app",
            "cpu": 190,
            "minutes": 15,
        }
    }
    assert fifth["xmrig in the container app"]["minutes"] == 20


def test_a_job_that_ends_or_eases_off_is_never_seen(procs: Any, box: tuple[Path, Path]) -> None:
    looks = _looks(
        procs,
        box,
        {
            # A backup: two looks flat out, then done. An app in a busy hour: 80% of a core.
            80: ("restic", "", [LOOK, LOOK, 0, 0, 0, 0]),
            81: ("node", APP_ID, [LOOK * 0.8] * 6),
            # A build that pins, pauses for one look, and pins again.
            82: ("cc1", "", [LOOK, LOOK, LOOK * 0.2, LOOK, LOOK, LOOK * 0.2]),
        },
    )
    assert all(items == {} for items in looks)


def test_the_host_another_runtime_and_kernel_threads(procs: Any, box: tuple[Path, Path]) -> None:
    host, proc = box
    process(proc, 90, "python3", 2.0)
    process(proc, 91, "java", 2.0, container="cd" * 32)  # no Docker file names this one
    write(proc, "92/stat", stat(92, "kswapd0", 2.0, 10.0, procs.HZ, flags=KTHREAD))
    write(proc, "93/stat", stat(93, "odd) name (x", 2.0, 10.0, procs.HZ))
    write(proc, "94/stat", "94 (gone")  # ended while we looked
    seen = procs.scan(host, proc)
    assert [(p.name, p.where) for p in seen.procs] == [
        ("systemd", "on the host"),
        ("python3", "on the host"),
        ("java", "in a container (cdcdcdcdcdcd)"),
        ("odd) name (x", "on the host"),
    ]
    assert seen.uptime == 1000.0


def test_a_restart_or_a_second_look_too_soon_measures_nothing(
    procs: Any, box: tuple[Path, Path]
) -> None:
    host, proc = box
    process(proc, 70, "xmrig", 2.0)
    _, memory = procs.cpu(procs.scan(host, proc), {})
    write(proc, "uptime", "1020.00 0.00\n")
    process(proc, 70, "xmrig", 22.0)
    assert procs.cpu(procs.scan(host, proc), memory) == ({}, memory)  # 20 seconds: no measure
    write(proc, "uptime", "40.00 0.00\n")  # the box restarted
    items, fresh = procs.cpu(
        procs.scan(host, proc), {**memory, "pinned": {"xmrig on the host": 600}}
    )
    assert items == {} and fresh["pinned"] == {} and fresh["uptime"] == 40.0


def _sent(traffic: Any, proc: Path, per_look: list[int], *, day_every: int = 1) -> list[Any]:
    """The items of each look, with `per_look` bytes sent before each and a new day every
    `day_every` looks."""
    memory: dict[str, Any] = {}
    total, out = 0, []
    for n, sent in enumerate(per_look):
        total += sent
        net_dev(proc, eth0=total, lo=10**12, docker0=10**12, veth1a2b=10**12)
        items, memory = traffic.sent(proc, 1000.0 + n * LOOK, 20_000 + n // day_every, memory)
        out.append(items)
    return out


def test_a_spike_in_bytes_sent_against_the_last_days(traffic: Any, tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    usual = [0, 40 * MB, 60 * MB, 50 * MB, 40 * MB]
    *quiet, spike, after = _sent(traffic, proc, [*usual, 900 * MB, 900 * MB])
    assert all(items == {} for items in quiet)
    assert spike == {"sent": {"mb": 900, "minutes": 5, "days": 14, "usual_mb": 60}}
    assert after == {}  # the same again is no longer more than the busiest day


def test_bytes_sent_stay_quiet_in_normal_life(traffic: Any, tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    # No history yet: a first backup on day two says nothing.
    assert _sent(traffic, proc, [0, 10 * MB, 5000 * MB]) == [{}, {}, {}]
    # A nightly backup that is in the last days, and a busy hour under three times the usual.
    nightly = [0, 800 * MB, 30 * MB, 800 * MB, 30 * MB, 800 * MB, 2000 * MB]
    assert all(items == {} for items in _sent(traffic, proc, nightly))
    # Three times the usual, but small: a tiny box sending 200 MB once.
    assert all(items == {} for items in _sent(traffic, proc, [0, MB, MB, MB, MB, 200 * MB]))


def test_a_counter_that_started_again_and_a_box_without_cards(traffic: Any, tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    net_dev(proc, eth0=5000 * MB)
    memory = {
        "total": 9000 * MB,
        "uptime": 500.0,
        "peaks": {"19999": 1.0, "19998": 1.0, "19997": 1.0},
    }
    items, fresh = traffic.sent(proc, 1000.0, 20_000, memory)
    assert items == {} and fresh["total"] == 5000 * MB and len(fresh["peaks"]) == 3
    net_dev(proc, lo=1, docker0=2)
    with pytest.raises(traffic.Unreadable):
        traffic.sent(proc, 1300.0, 20_000, fresh)


def _outbound(traffic: Any, procs: Any, box: tuple[Path, Path], uptime: float, memory: Any) -> Any:
    host, proc = box
    write(proc, "uptime", f"{uptime} 0.00\n")
    return traffic.outbound(proc, procs.scan(host, proc), memory)


def test_only_a_connection_that_stays_open_to_a_public_address_counts(
    traffic: Any, procs: Any, box: tuple[Path, Path]
) -> None:
    _, proc = box
    process(proc, 70, "node", 2.0, container=APP_ID)
    sockets(
        proc,
        1,
        listen(443),
        connection(443, "192.0.2.200", 51000),  # a visitor: someone connected to us
        connection(40001, API, 443),
        connection(40002, "10.0.0.5", 5432),  # the database next door
        connection(40003, "127.0.0.1", 6379),
        connection(40004, C2, 22),
    )
    sockets(proc, 70, connection(40005, C2, 4444))
    parts, memory = _outbound(traffic, procs, box, 1000.0, {})
    assert parts == {"outbound": {}, "outbound_ssh": {}} and len(memory["open"]) == 3
    sockets(proc, 1, listen(443), connection(40004, C2, 22), connection(40009, API, 443))
    parts, memory = _outbound(traffic, procs, box, 2900.0, memory)
    # The API call is a new connection each time: never open for long.
    assert parts["outbound"] == {
        "45.33.32.0/24 port 4444 from the container app": {
            "address": C2,
            "port": 4444,
            "place": "the container app",
            "minutes": 31,
        }
    }
    assert parts["outbound_ssh"] == {
        "45.33.32.0/24 port 22 from the host": {
            "address": C2,
            "port": 22,
            "place": "the host",
            "minutes": 31,
        }
    }
    parts, _ = _outbound(traffic, procs, box, 60.0, memory)  # the box restarted
    assert parts == {"outbound": {}, "outbound_ssh": {}}


def test_the_events_look_learns_for_a_day_and_reads_no_secret(box: tuple[Path, Path]) -> None:
    events = load("events")
    host, proc = box
    process(proc, 70, "xmrig", 2.0, container=APP_ID)
    net_dev(proc, eth0=MB)
    sockets(proc, 1, connection(40004, C2, 443))
    first = events.collect(host, proc, {}, now=1_000_000.0)
    parts = first["parts"]
    assert first["version"] == events.VERSION and first["memory"]["since"] == 1_000_000.0
    assert all(
        parts[name] == {"ok": True, "items": {}, "learning": True}
        for name in ("cpu", "outbound", "outbound_ssh")
    )
    assert parts["sent"] == {"ok": True, "items": {}}
    assert parts["logins"]["ok"] is False  # this fake box has no logs
    later = events.collect(host, proc, first["memory"], now=1_000_000.0 + events.LEARN)
    assert "learning" not in later["parts"]["cpu"] and "learning" not in later["parts"]["outbound"]
    assert TYPED not in json.dumps(first) + json.dumps(later)  # command lines, container env
    other = events.collect(host, proc, {**first["memory"], "version": 0}, now=2_000_000.0)
    assert other["memory"]["since"] == 2_000_000.0  # another shape of memory starts again


def test_a_section_that_cannot_be_read_keeps_its_memory(box: tuple[Path, Path]) -> None:
    events = load("events")
    host, proc = box
    (proc / "uptime").unlink()
    memory = {"version": events.VERSION, "since": 5.0, "cpu": {"uptime": 1.0}, "sent": {"total": 7}}
    out = events.collect(host, proc, memory, now=10.0)
    assert all(out["parts"][name]["ok"] is False for name in ("cpu", "sent", "outbound"))
    assert out["memory"]["cpu"] == {"uptime": 1.0} and out["memory"]["sent"] == {"total": 7}
    assert "outbound_ssh" not in out["parts"]
