"""Tests for core.bounded_read: an answer that never stops sending a little (a heartbeat) is cut off
by the wall-clock cap, a Server-Sent Events stream isn't read at all, the size cap still holds,
and a normal body comes back whole. No network: httpx's MockTransport serves the answers.
Uses: httpx, core.bounded_read, core.targets.get_capped. Used by: pytest.
"""

import time
from collections.abc import Iterator

import httpx

from core.bounded_read import read_capped
from core.targets import get_capped


class Heartbeat(httpx.SyncByteStream):
    """A body that never ends: a few bytes every 50 ms, like a live update stream."""

    def __iter__(self) -> Iterator[bytes]:
        while True:
            time.sleep(0.05)
            yield b": ping\n"


def _client(
    content_type: str, stream: httpx.SyncByteStream | None = None, body: bytes = b""
) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        if stream is not None:
            return httpx.Response(200, headers={"content-type": content_type}, stream=stream)
        return httpx.Response(200, headers={"content-type": content_type}, content=body)

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_a_body_that_never_ends_stops_at_the_time_cap() -> None:
    with (
        _client("text/plain", Heartbeat()) as client,
        client.stream("GET", "https://a.example/") as r,
    ):
        started = time.monotonic()
        body = read_capped(r, 20_000_000, max_seconds=0.5)
    assert time.monotonic() - started < 2
    assert body.startswith(b": ping")


def test_a_live_stream_is_not_read() -> None:
    with (
        _client("text/event-stream; charset=utf-8", Heartbeat()) as client,
        client.stream("GET", "https://a.example/events") as r,
    ):
        started = time.monotonic()
        assert read_capped(r, 1000) == b""
    assert time.monotonic() - started < 1


def test_the_size_cap_and_a_normal_body() -> None:
    with _client("text/html", body=b"x" * 5000) as client:
        with client.stream("GET", "https://a.example/") as r:
            assert read_capped(r, 1000) == b"x" * 1000
        r2, body = get_capped(client, "https://a.example/", 10_000)
        assert r2.status_code == 200
        assert body == b"x" * 5000
