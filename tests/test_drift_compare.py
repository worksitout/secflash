"""Tests for the drift check's rules (pure, no network): the first look is a quiet baseline, a part
that wasn't read is never a change, a real change makes one row, and values that rotate by design
(a CDN's addresses, a renewed certificate, hashed bundle names, a script made per request) don't
flood. Also how a page's scripts are listed and how hash-like parts of an address are masked.

Uses: worker.jobs.drift (compare, read, scripts). Used by: pytest.
"""

from datetime import UTC, datetime, timedelta
from typing import Any

from worker.jobs.drift.compare import INFO, NOTABLE, QUIET_STREAK, STEADY_LOOKS, Change, compare
from worker.jobs.drift.read import Reading
from worker.jobs.drift.scripts import has_hashed_name, script_urls, slot

NOW = datetime(2026, 11, 9, 12, 0, tzinfo=UTC)
SHOP = "https://shop.example"


def cert(fingerprint: str = "aa", issuer: str = "Let's Encrypt", **over: Any) -> dict[str, Any]:
    base = {
        "fingerprint": fingerprint,
        "issuer": issuer,
        "names": ["shop.example"],
        "not_after": "2027-01-10T00:00:00+00:00",
    }
    return {**base, **over}


def looks(*readings: Reading) -> tuple[list[list[Change]], dict[str, Any]]:
    """Each reading an hour after the last. Returns the changes of every look and the last state."""
    state: dict[str, Any] = {}
    found = []
    for i, reading in enumerate(readings):
        changes, state = compare(state, reading, NOW + timedelta(hours=i))
        found.append(changes)
    return found, state


def dns(**records: list[str]) -> Reading:
    return Reading(dns=dict(records))


def scripts(own: dict[str, str] | None = None, third: list[str] | None = None) -> Reading:
    """own: address -> content hash ("" for one that wasn't read this time)."""
    own = own or {}
    return Reading(
        scripts={"own": list(own), "third": third or []},
        hashes={url: digest for url, digest in own.items() if digest},
    )


def test_the_first_look_is_a_quiet_baseline() -> None:
    first = Reading(
        dns={"A": ["203.0.113.5"], "MX": ["mail.shop.example"]},
        certificate=cert(),
        headers={"x-frame-options": "DENY"},
        scripts={"own": [f"{SHOP}/app.js"], "third": ["https://cdn.example/lib.js"]},
        hashes={f"{SHOP}/app.js": "h1"},
    )
    found, state = looks(first)
    assert found == [[]]
    assert state["dns"]["MX"] == ["mail.shop.example"] and state["certificate"]["issuer"]


def test_the_same_look_again_changes_nothing() -> None:
    reading = Reading(dns={"A": ["203.0.113.5"]}, certificate=cert(), headers={"a": "b"})
    assert looks(reading, reading, reading)[0] == [[], [], []]


def test_a_part_that_wasnt_read_is_never_a_change() -> None:
    full = Reading(
        dns={"A": ["203.0.113.5"], "MX": ["mail.shop.example"]},
        certificate=cert(),
        headers={"x-frame-options": "DENY"},
        scripts={"own": [], "third": ["https://cdn.example/lib.js"]},
    )
    nothing = Reading(unread=[{"part": "DNS", "why": "the lookup failed"}])
    found, state = looks(full, nothing, full)
    assert found == [[], [], []]
    assert state["headers"] == {"x-frame-options": "DENY"}


def test_a_part_read_for_the_first_time_later_is_its_own_baseline() -> None:
    found, _ = looks(dns(A=["203.0.113.5"]), Reading(certificate=cert()))
    assert found == [[], []]


def test_changed_mail_servers_make_one_notable_row() -> None:
    found, _ = looks(dns(MX=["mail.shop.example"]), dns(MX=["mx.evil.example"]))
    [change] = found[1]
    assert change.part == "dns" and change.severity == NOTABLE
    assert change.title == "DNS MX records changed"
    assert (change.old, change.new) == ("mail.shop.example", "mx.evil.example")


def test_name_servers_and_cname_are_notable_and_txt_is_info() -> None:
    before = dns(NS=["ns1.host.example"], CNAME=["a.host.example"], TXT=["site-verify=1"])
    after = dns(NS=["ns1.other.example"], CNAME=["b.other.example"], TXT=["site-verify=2"])
    by_title = {c.title: c.severity for c in looks(before, after)[0][1]}
    assert by_title == {
        "DNS NS records changed": NOTABLE,
        "DNS CNAME records changed": NOTABLE,
        "DNS TXT records changed": INFO,
    }


def test_a_changed_spf_record_is_notable() -> None:
    before = dns(TXT=["v=spf1 include:_spf.mail.example -all", "site-verify=1"])
    after = dns(TXT=["v=spf1 include:_spf.evil.example -all", "site-verify=1"])
    [change] = looks(before, after)[0][1]
    assert (change.title, change.severity) == ("SPF record changed", NOTABLE)


def test_cdn_addresses_behind_a_cname_never_make_a_row() -> None:
    def look(*addresses: str) -> Reading:
        return dns(CNAME=["shop.cdn.example"], A=list(addresses))

    found, _ = looks(
        look("198.51.100.1"), look("203.0.113.9", "192.0.2.4"), look("100.64.0.1"), look("8.8.4.4")
    )
    assert found == [[], [], [], []]


def test_an_address_in_a_range_seen_before_is_quiet() -> None:
    found, _ = looks(dns(A=["203.0.113.5"]), dns(A=["203.0.200.77"]), dns(A=["203.0.113.5"]))
    assert found == [[], [], []]


def test_a_new_range_next_to_known_ones_is_one_info_row() -> None:
    found, _ = looks(dns(A=["203.0.113.5"]), dns(A=["203.0.113.5", "198.51.100.7"]))
    [change] = found[1]
    assert (change.title, change.severity) == ("DNS A records: new address range", INFO)
    assert change.new == "198.51.100.7\n203.0.113.5"


def test_a_steady_address_that_moves_away_is_notable() -> None:
    steady = [dns(A=["203.0.113.5"])] * (STEADY_LOOKS + 1)
    found, _ = looks(*steady, dns(A=["198.51.100.7"]))
    [change] = found[-1]
    assert (change.title, change.severity) == ("DNS A records moved to a new network", NOTABLE)
    assert sum(len(f) for f in found[:-1]) == 0


def test_addresses_that_keep_rotating_never_look_like_a_move() -> None:
    # A load balancer without a CNAME: every answer is in ranges never seen.
    rotating = [dns(A=[f"{n}.10.0.1"]) for n in range(11, 11 + STEADY_LOOKS + 5)]
    found, _ = looks(*rotating)
    assert {c.severity for f in found for c in f} == {INFO}
    assert all(len(f) <= 1 for f in found)


def test_a_renewed_certificate_from_the_same_issuer_is_info() -> None:
    renewed = cert("bb", not_after="2027-04-10T00:00:00+00:00")
    found, _ = looks(Reading(certificate=cert()), Reading(certificate=renewed))
    [change] = found[1]
    assert (change.title, change.severity) == ("Certificate renewed", INFO)
    assert change.old == "Let's Encrypt, expires 2027-01-10"
    assert change.new == "Let's Encrypt, expires 2027-04-10"


def test_two_certificates_served_in_turn_dont_flood() -> None:
    a, b = Reading(certificate=cert("aa")), Reading(certificate=cert("bb"))
    found, _ = looks(a, b, a, b, a, b)
    assert [len(f) for f in found] == [0, 1, 0, 0, 0, 0]


def test_a_new_issuer_is_notable_and_a_known_one_is_a_renewal() -> None:
    lets, google = cert("aa"), cert("bb", "Google Trust Services")
    found, _ = looks(
        Reading(certificate=lets),
        Reading(certificate=google),
        Reading(certificate=cert("cc")),  # back to the first issuer, a new certificate
    )
    [changed] = found[1]
    assert (changed.title, changed.severity) == ("Certificate issuer changed", NOTABLE)
    assert (changed.old, changed.new) == ("Let's Encrypt", "Google Trust Services")
    [again] = found[2]
    assert (again.title, again.severity) == ("Certificate renewed", INFO)


def test_a_certificate_covering_other_names_is_info() -> None:
    wider = cert("bb", names=["shop.example", "www.shop.example"])
    [change] = looks(Reading(certificate=cert()), Reading(certificate=wider))[0][1]
    assert change.title == "Certificate replaced, covering other names"
    assert change.severity == INFO and change.new == "shop.example\nwww.shop.example"


def test_a_removed_header_is_notable_added_and_changed_are_info() -> None:
    before = {"content-security-policy": "default-src 'self'", "referrer-policy": "no-referrer"}
    after = {"referrer-policy": "origin", "x-frame-options": "DENY"}
    found, _ = looks(Reading(headers=before), Reading(headers=after))
    by_title = {c.title: c for c in found[1]}
    removed = by_title["Security header removed: content-security-policy"]
    assert removed.severity == NOTABLE
    assert (removed.old, removed.new) == ("content-security-policy: default-src 'self'", "none")
    assert by_title["Security header added: x-frame-options"].severity == INFO
    changed = by_title["Security header changed: referrer-policy"]
    assert (changed.severity, changed.old, changed.new) == (INFO, "no-referrer", "origin")
    assert len(found[1]) == 3


def test_a_deploy_with_hashed_bundle_names_is_one_info_row() -> None:
    def build(tag: str) -> Reading:
        names = ("main", "vendor", "runtime", "page")
        return scripts({f"{SHOP}/assets/{n}-{tag}.js": "" for n in names})

    found, _ = looks(build("3f2a1b9c"), build("77c0de41"), build("77c0de41"))
    [change] = found[1]
    assert change.severity == INFO and change.part == "scripts"
    assert change.title == "The app's own scripts changed: 4 files"
    assert "/assets/main-3f2a1b9c.js" in change.old and "/assets/main-77c0de41.js" in change.new
    assert found[2] == []


def test_a_plain_named_script_with_new_content_is_one_info_row() -> None:
    url = f"{SHOP}/static/app.js"
    found, state = looks(scripts({url: "a" * 64}), scripts({url: "b" * 64}), scripts({url: ""}))
    [change] = found[1]
    assert change.title == "The app's own scripts changed: 1 file"
    assert (change.old, change.new) == (
        "/static/app.js aaaaaaaaaaaa",
        "/static/app.js bbbbbbbbbbbb",
    )
    # Not read on the third look: the last hash is kept and nothing is reported.
    assert found[2] == [] and state["own"][url]["hash"] == "b" * 64


def test_a_script_made_per_request_goes_quiet() -> None:
    url = f"{SHOP}/cart/state.js"
    found, _ = looks(*[scripts({url: f"{n:064d}"}) for n in range(8)])
    assert [len(f) for f in found] == [0] + [1] * (QUIET_STREAK - 1) + [0] * (8 - QUIET_STREAK)


def test_a_script_that_holds_still_again_is_reported_again() -> None:
    url = f"{SHOP}/static/app.js"
    hashes = ["1", "2", "3", "4", "4", "5"]
    found, _ = looks(*[scripts({url: h * 64}) for h in hashes])
    assert [len(f) for f in found] == [0, 1, 1, 0, 0, 1]


def test_a_script_from_a_new_host_is_notable() -> None:
    known = ["https://cdn.example/lib.js"]
    found, _ = looks(scripts(third=known), scripts(third=[*known, "https://evil.example/s.js"]))
    [change] = found[1]
    assert (change.title, change.severity) == ("New third-party script from evil.example", NOTABLE)
    assert (change.old, change.new) == ("none", "https://evil.example/s.js")


def test_a_new_script_from_a_known_host_is_info() -> None:
    known = ["https://cdn.example/lib.js"]
    found, _ = looks(scripts(third=known), scripts(third=[*known, "https://cdn.example/more.js"]))
    [change] = found[1]
    assert (change.title, change.severity) == ("New third-party script from a known host", INFO)


def test_third_party_scripts_that_rotate_or_come_and_go_are_quiet() -> None:
    lib = "https://cdn.example/lib.js"
    found, _ = looks(
        scripts(third=[lib, "https://cdn.example/w.js?v=1730000000"]),
        scripts(third=[lib, "https://cdn.example/w.js?v=1730999999"]),  # a cache stamp
        scripts(third=[]),  # all gone: no row
        scripts(third=[lib]),  # back again: seen before
    )
    assert found == [[], [], [], []]


def test_many_new_hosts_at_once_stay_a_handful_of_rows() -> None:
    burst = [f"https://h{n}.example/s.js" for n in range(30)]
    found, _ = looks(scripts(third=[]), scripts(third=burst))
    assert len(found[1]) == 6 and {c.severity for c in found[1]} == {NOTABLE}


def test_a_value_not_seen_for_half_a_year_is_new_again() -> None:
    lib, old = "https://cdn.example/lib.js", "https://old.example/s.js"
    state: dict[str, Any] = {}
    _, state = compare(state, scripts(third=[lib, old]), NOW)
    _, state = compare(state, scripts(third=[lib]), NOW + timedelta(days=100))
    changes, _ = compare(state, scripts(third=[lib, old]), NOW + timedelta(days=200))
    assert [c.title for c in changes] == ["New third-party script from old.example"]


def test_slot_masks_build_hashes_and_keeps_words() -> None:
    assert slot(f"{SHOP}/assets/index-D3f4Ab12.js") == f"{SHOP}/assets/index-*.js"
    assert slot(f"{SHOP}/_next/static/chunks/4bd1b696-c023c6e3521b1417.js") == (
        f"{SHOP}/_next/static/chunks/*-*.js"
    )
    assert slot(f"{SHOP}/js/app.js?ver=20261109") == f"{SHOP}/js/app.js?ver=*"
    plain = "https://cdn.example/bootstrap5/datatables.min.js?id=GTM-ABC12"
    assert slot(plain) == plain
    assert has_hashed_name(f"{SHOP}/main.3f2a1b9c.js") and not has_hashed_name(f"{SHOP}/app.js")


def test_script_urls_reads_the_html_only() -> None:
    html = (
        '<html><head><base href="/shop/"><script src="app.js"></script>'
        '<script src="/static/lib.js#x"></script><script src="//cdn.example/t.js"></script>'
        '<script src="app.js"></script><script>inline()</script>'
        '<script src="data:text/javascript,1"></script></head></html>'
    )
    assert script_urls(html, f"{SHOP}/") == [
        f"{SHOP}/shop/app.js",
        f"{SHOP}/static/lib.js",
        "https://cdn.example/t.js",
    ]
