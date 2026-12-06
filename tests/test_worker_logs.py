"""Tests that no process writes a key to its log: httpx logs each request's full URL at INFO, and
keys and secret webhook addresses travel in URLs, so both workers and the API silence it.

Uses: httpx, core.logs, worker.main, worker.light, app.main. Used by: pytest.
"""

import logging
import os
import subprocess
import sys
from collections.abc import Callable, Iterator
from pathlib import Path

import httpx
import pytest

from worker import light
from worker import main as worker_main

ROOT = Path(__file__).resolve().parent.parent
SECRET_URL = "https://www.googleapis.com/pagespeedonline/v5/runPagespeed?key=AIzaSECRET"


class _Started(BaseException):
    """Stops a worker's main() right after its logging is set up."""


def _stop(*_args: object) -> None:
    raise _Started


@pytest.fixture(autouse=True)
def _chatty_clients() -> Iterator[None]:
    """httpx as a fresh process has it: no level of its own, so it follows the root logger."""
    loggers = [logging.getLogger(name) for name in ("httpx", "httpcore")]
    before = [lg.level for lg in loggers]
    for lg in loggers:
        lg.setLevel(logging.NOTSET)
    yield
    for lg, level in zip(loggers, before, strict=True):
        lg.setLevel(level)


def _request() -> None:
    transport = httpx.MockTransport(lambda _: httpx.Response(200, json={}))
    with httpx.Client(transport=transport) as client:
        client.get(SECRET_URL)


def test_httpx_really_logs_the_url_when_nothing_silences_it(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Guards the tests below: without this they'd pass if httpx stopped logging anyway."""
    with caplog.at_level(logging.INFO):
        _request()
    assert "AIzaSECRET" in caplog.text


@pytest.mark.parametrize("worker", [worker_main.main, light.main], ids=["main", "light"])
def test_a_worker_never_logs_a_url_with_a_key(
    worker: Callable[[], None],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(worker_main, "get_settings", _stop)
    monkeypatch.setattr(light, "get_settings", _stop)
    with pytest.raises(_Started):
        worker()
    with caplog.at_level(logging.INFO):
        _request()
    assert "AIzaSECRET" not in caplog.text
    assert logging.getLogger("httpx").level == logging.WARNING
    assert logging.getLogger("httpcore").level == logging.WARNING


def test_the_api_silences_them_too() -> None:
    """In a process of its own: the API can only be started once per process."""
    code = "import logging, app.main; print(logging.getLogger('httpx').level)"
    paths = [str(ROOT), str(ROOT / "api")]
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(paths)}
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code], capture_output=True, text=True, env=env, check=True
    )
    assert done.stdout.strip() == str(logging.WARNING)
