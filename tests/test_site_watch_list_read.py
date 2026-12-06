"""Tests for reading the list of malware addresses, with no database and no real download: the
three shapes a list comes in (a hosts file, plain addresses, URLhaus's CSV rows), what isn't a
host, the size cap, an unchanged list, and a failed download whose error never names the address
(it can hold the list's access key).

Uses: worker.jobs.site_watch.listed, respx, httpx. Used by: pytest.
"""

from collections.abc import Iterator

import httpx
import pytest
import respx

from core.config import get_settings
from worker.jobs.site_watch import listed

LIST_URL = "https://lists.example/v2/files/exports/SECRET-KEY-123/hostfile.txt"
HOSTFILE = """\
# Hosts file of malware sites
# Last updated: 2026-11-17 02:00:00 (UTC)
127.0.0.1\tlocalhost
127.0.0.1\tbad-downloads.example
127.0.0.1\tPhish.Shop.Example.
0.0.0.0 tracker.example
"""
PLAIN = """\
http://198.51.100.7:8080/bin/x.sh
https://files.bad.example/invoice.exe
http://user:pw@login.bad.example/a?b=c
"""
CSV = """\
################################################################
# abuse.ch URLhaus Database Dump (CSV - recent URLs only)      #
################################################################
#
# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
"3700001","2026-11-17 01:59:07","http://203.0.113.9/arm7","online","2026-11-17 01:59:07","malware_download","elf,mirai","https://urlhaus.abuse.ch/url/3700001/","anon"
"3700000","2026-11-17 01:58:11","https://cdn.dropper.example/a/b.zip","offline","","malware_download","None","https://urlhaus.abuse.ch/url/3700000/","anon"
"""


@pytest.fixture
def list_set(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("SITE_LIST_URL", LIST_URL)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def hosts(text: str) -> set[str]:
    return {h for line in text.splitlines() for h in listed.hosts_in(line)}


def test_a_hosts_file_gives_its_names_and_never_localhost() -> None:
    assert hosts(HOSTFILE) == {"bad-downloads.example", "phish.shop.example", "tracker.example"}


def test_plain_addresses_give_their_hosts() -> None:
    assert hosts(PLAIN) == {"198.51.100.7", "files.bad.example", "login.bad.example"}


def test_csv_rows_give_the_reported_address_not_the_link_back_to_the_list() -> None:
    assert hosts(CSV) == {"203.0.113.9", "cdn.dropper.example"}


@pytest.mark.parametrize(
    "line", ["", "# comment", "; note", "just some words here", "127.0.0.1", "<html>", "id,url"]
)
def test_lines_that_name_no_host_give_nothing(line: str) -> None:
    assert list(listed.hosts_in(line)) == []


def test_no_address_means_no_list(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SITE_LIST_URL", raising=False)
    get_settings.cache_clear()
    assert listed.list_url() == ""
    assert "SECRET" not in repr(get_settings())


def test_the_list_is_named_after_where_it_comes_from(
    list_set: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert listed.list_name() == "lists.example"
    monkeypatch.setenv("SITE_LIST_URL", "https://urlhaus-api.abuse.ch/v2/files/exports/K/x.csv")
    get_settings.cache_clear()
    assert listed.list_name() == "URLhaus"


@respx.mock
def test_a_download_gives_the_hosts_and_the_validator(list_set: None) -> None:
    answer = httpx.Response(200, text=HOSTFILE, headers={"ETag": "v1"})
    respx.get(LIST_URL).mock(return_value=answer)
    with httpx.Client() as client:
        assert listed._download(client, "") == (
            {"bad-downloads.example", "phish.shop.example", "tracker.example"},
            "v1",
        )


@respx.mock
def test_an_unchanged_list_isnt_read_again(list_set: None) -> None:
    route = respx.get(LIST_URL).mock(return_value=httpx.Response(304))
    with httpx.Client() as client:
        assert listed._download(client, "v1") is None
    assert route.calls.last.request.headers["If-None-Match"] == "v1"


@respx.mock
@pytest.mark.parametrize(
    ("answer", "why"),
    [
        (httpx.Response(403, text="Auth-Key missing"), "answered 403"),
        (httpx.Response(200, text="<html><body>Sign in</body></html>"), "reads as an address"),
        (httpx.ConnectError("no route to lists.example"), "ConnectError"),
    ],
)
def test_a_failed_download_says_why_without_the_address(
    list_set: None, answer: httpx.Response | Exception, why: str
) -> None:
    if isinstance(answer, Exception):
        respx.get(LIST_URL).mock(side_effect=answer)
    else:
        respx.get(LIST_URL).mock(return_value=answer)
    with httpx.Client() as client, pytest.raises(listed.ListUnread) as failed:
        listed._download(client, "")
    assert why in str(failed.value)
    assert "SECRET" not in str(failed.value) and "lists.example" not in str(failed.value)
    assert failed.value.__cause__ is None  # the chained error would name the address


@respx.mock
def test_a_download_larger_than_the_list_is_stopped(
    list_set: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(listed, "MAX_BYTES", 200)
    body = "".join(f"127.0.0.1 host{n}.example\n" for n in range(50))
    respx.get(LIST_URL).mock(return_value=httpx.Response(200, text=body))
    with httpx.Client() as client, pytest.raises(listed.ListUnread, match="larger"):
        listed._download(client, "")
