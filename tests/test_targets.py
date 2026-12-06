"""Tests for the SSRF guard: blocked addresses, names, schemes, ports, redirects, dev switch.

Uses: core.targets, the fake test site. Used by: pytest.
"""

import ipaddress
from collections.abc import Iterator

import httpx
import pytest

from core.config import get_settings
from core.targets import (
    TargetBlocked,
    check_hostname,
    check_ip,
    check_url,
    get_capped,
    guarded_client,
    normalize_app_url,
    resolve_checked,
)
from tests.site.server import FakeSite
from worker.jobs.guard_proxy import HostGuard


@pytest.fixture(autouse=True)
def _no_dev(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SECFLASH_DEV_ALLOW_LOCAL", raising=False)
    get_settings.cache_clear()


@pytest.mark.parametrize(
    "ip",
    [
        "10.0.0.1",
        "172.17.0.2",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "64:ff9b::7f00:1",  # NAT64 of 127.0.0.1
        "64:ff9b::a9fe:a9fe",  # NAT64 of the metadata address
        "::7f00:1",  # IPv4-compatible 127.0.0.1
        "::a00:1",  # IPv4-compatible 10.0.0.1
        "fec0::1",  # site-local
    ],
)
def test_blocks_non_public_addresses(ip: str) -> None:
    with pytest.raises(TargetBlocked):
        check_ip(ipaddress.ip_address(ip))


def test_the_dev_switch_opens_loopback_but_never_the_embedded_addresses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SECFLASH_DEV_ALLOW_LOCAL", "1")
    get_settings.cache_clear()
    check_ip(ipaddress.ip_address("::1"))
    with pytest.raises(TargetBlocked):
        check_ip(ipaddress.ip_address("64:ff9b::7f00:1"))
    get_settings.cache_clear()


def test_allows_public_address() -> None:
    check_ip(ipaddress.ip_address("93.184.215.14"))
    check_ip(ipaddress.ip_address("2606:4700::1111"))


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "gopher://x.example",
        "ftp://example.com",
        "http://postgres:5432/",
        "http://gatus:8080/",
        "http://localhost/",
        "http://n8n/",
        "http://metadata.google.internal/",
        "http://example.com:8080/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://intranet/",
    ],
)
def test_check_url_blocks(url: str) -> None:
    with pytest.raises(TargetBlocked):
        check_url(url)


BAD_HOSTS = [
    "shop..example.com",
    ".example.com",
    "a" * 64 + ".example.com",
    "\u00fc" * 60 + ".example.com",  # short as text, too long once IDNA-encoded
]


@pytest.mark.parametrize("host", BAD_HOSTS)
def test_a_malformed_host_is_refused_not_a_crash(host: str) -> None:
    with pytest.raises(TargetBlocked):
        resolve_checked(host, 443)


@pytest.mark.parametrize("host", BAD_HOSTS)
def test_the_scan_guard_refuses_a_malformed_host(host: str) -> None:
    guard = HostGuard([])
    assert guard.allows(f"https://{host}/") is False
    assert guard.blocked == [f"https://{host}/"]


def test_a_longest_allowed_label_still_passes() -> None:
    check_hostname("a" * 63 + ".example.com")


def test_check_url_allows_extra_port_per_app() -> None:
    check_url("https://example.com:8443/", [8443])


def test_resolve_blocks_name_pointing_inside() -> None:
    # localhost.localtest.me style names aren't reliable offline; resolve a literal.
    with pytest.raises(TargetBlocked):
        resolve_checked("127.0.0.1", 80)


def test_client_blocks_local_app_and_redirects() -> None:
    with FakeSite("bad") as app, guarded_client() as c, pytest.raises(TargetBlocked):
        c.get(app.url + "/")


def test_dev_switch_allows_loopback_but_not_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECFLASH_DEV_ALLOW_LOCAL", "1")
    get_settings.cache_clear()
    with FakeSite("bad") as app, guarded_client() as c:
        assert c.get(app.url + "/").status_code == 200
    with pytest.raises(TargetBlocked):
        check_ip(ipaddress.ip_address("169.254.169.254"))
    with pytest.raises(TargetBlocked):
        check_hostname("postgres")


def test_redirect_to_internal_is_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    """A public page that redirects inside must not be followed."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/"})

    with guarded_client() as c:
        c._transport = httpx.MockTransport(handler)  # stand-in for the first hop
        with pytest.raises(TargetBlocked):
            c.get("https://example.com/")


def test_normalize_app_url() -> None:
    assert normalize_app_url("Example.com/path?q=1") == (
        "https://example.com",
        "example.com",
        None,
    )
    assert normalize_app_url("http://example.com:80") == (
        "http://example.com",
        "example.com",
        None,
    )
    assert normalize_app_url("https://example.com:8443")[0] == "https://example.com:8443"
    with pytest.raises(TargetBlocked):
        normalize_app_url("https://user:pw@example.com")
    with pytest.raises(TargetBlocked):
        normalize_app_url("javascript:alert(1)")


def test_get_capped_reads_only_up_to_the_cap() -> None:
    sent = {"bytes": 0}

    def stream() -> Iterator[bytes]:
        for _ in range(1000):  # a 64 MB body, never fully read
            sent["bytes"] += 65536
            yield b"x" * 65536

    transport = httpx.MockTransport(lambda _r: httpx.Response(200, content=stream()))
    with httpx.Client(transport=transport) as c:
        r, body = get_capped(c, "https://shop.example/backup.zip", 200_000)
    assert r.status_code == 200 and len(body) == 200_000
    assert sent["bytes"] < 1_000_000
