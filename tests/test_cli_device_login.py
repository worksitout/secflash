"""Tests for `secflash login` signing in with the browser, against a fake SecFlash (httpx
MockTransport; no network, no database, no real browser or sleep): the code and link printed and
the browser opened, waiting while pending, slowing down when told, the token saved and never
printed, denied and expired with plain messages and nothing saved, the address asked once then
remembered, an older SecFlash without the endpoint, and --token on stdin for CI.
Uses: httpx, secflash_cli (creds, device). Used by: pytest.
"""

import io
import json
from pathlib import Path
from typing import Any

import httpx

from secflash_cli import creds, device

URL = "https://secflash.example"
TOKEN = "sfm_DeviceLoginToken_xyz789"


class MemoryStore:
    def __init__(self) -> None:
        self.saved: dict[str, str] = {}

    def get(self, key: str) -> str | None:
        return self.saved.get(key)

    def set(self, key: str, value: str) -> None:
        self.saved[key] = value


class FakeServer:
    """Answers start, then each poll from `polls` in turn, and MCP initialize."""

    def __init__(self, polls: list[tuple[int, dict[str, Any]]], start_status: int = 200) -> None:
        self.polls = polls
        self.start_status = start_status
        self.started: list[dict[str, Any]] = []
        self.polled = 0
        self.headers: list[str | None] = []

    def __call__(self, r: httpx.Request) -> httpx.Response:
        path = r.url.path
        if path == "/api/device/start":
            self.headers.append(r.headers.get("x-secflash"))
            self.started.append(json.loads(r.content))
            if self.start_status != 200:
                return httpx.Response(self.start_status, json={"detail": "Too many sign-ins."})
            return httpx.Response(
                200,
                json={
                    "device_code": "dev-code-123",
                    "user_code": "BCDF-GHJK",
                    "verify_url": f"{URL}/device?code=BCDF-GHJK",
                    "expires_in": 600,
                    "interval": 5,
                },
            )
        if path == "/api/device/poll":
            assert json.loads(r.content) == {"device_code": "dev-code-123"}
            status, body = self.polls[min(self.polled, len(self.polls) - 1)]
            self.polled += 1
            return httpx.Response(status, json=body)
        if path == "/api/mcp":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {}})
        return httpx.Response(404)

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self))


PENDING = (400, {"error": "authorization_pending", "interval": 5})
GRANTED = (200, {"token": TOKEN, "server_url": URL})


def _home(tmp_path: Path) -> dict[str, str]:
    return {"APPDATA": str(tmp_path), "XDG_CONFIG_HOME": str(tmp_path), "HOME": str(tmp_path)}


def _login(
    fake: FakeServer, env: dict[str, str], argv: list[str] | None = None, **kw: Any
) -> tuple[int, str, list[float], list[str], MemoryStore]:
    out, store = io.StringIO(), MemoryStore()
    slept: list[float] = []
    opened: list[str] = []

    def open_browser(link: str) -> bool:
        opened.append(link)
        return True

    code = creds.run_login(
        ["--url", URL] if argv is None else argv,
        env,
        store=store,
        http=fake.client(),
        out=out,
        open_browser=open_browser,
        sleep=slept.append,
        **kw,
    )
    return code, out.getvalue(), slept, opened, store


def test_signs_in_and_saves_the_token(tmp_path: Path) -> None:
    env = _home(tmp_path)
    fake = FakeServer([PENDING, PENDING, GRANTED])
    code, text, slept, opened, store = _login(fake, env)
    assert code == 0, text
    assert "BCDF-GHJK" in text and f"{URL}/device?code=BCDF-GHJK" in text
    assert opened == [f"{URL}/device?code=BCDF-GHJK"]
    assert slept == [5, 5, 5] and fake.polled == 3
    assert store.saved == {"token": TOKEN} and TOKEN not in text
    assert fake.started[0]["client"] == "cli" and fake.headers == ["1"]
    assert json.loads(creds.config_path(env).read_text(encoding="utf-8")) == {"url": URL}
    assert "the token works" in text


def test_slow_down_waits_longer(tmp_path: Path) -> None:
    fake = FakeServer([(400, {"error": "slow_down", "interval": 10}), PENDING, GRANTED])
    code, _, slept, _, _ = _login(fake, _home(tmp_path))
    assert code == 0 and slept == [5, 10, 10]


def test_denied_and_expired_save_nothing(tmp_path: Path) -> None:
    env = _home(tmp_path)
    denied = FakeServer([PENDING, (400, {"error": "access_denied"})])
    code, text, _, _, store = _login(denied, env)
    assert code == 1 and "denied" in text and store.saved == {}
    assert not creds.config_path(env).exists()

    expired = FakeServer([(400, {"error": "expired_token"})])
    code, text, _, _, store = _login(expired, env)
    assert code == 1 and "expired" in text and store.saved == {}


def test_gives_up_when_the_code_runs_out(tmp_path: Path) -> None:
    out, now = io.StringIO(), [0.0]

    def sleep(s: float) -> None:
        now[0] += s

    fake = FakeServer([PENDING])
    try:
        device.sign_in(
            URL,
            http=fake.client(),
            name="pc",
            out=out,
            open_browser=lambda _: False,
            sleep=sleep,
            clock=lambda: now[0],
        )
        raise AssertionError("no token expected")
    except device.DeviceError as exc:
        assert "expired" in str(exc)
    assert fake.polled == 120  # 600 s at 5 s
    assert "Open the link in a browser." in out.getvalue()


def test_no_browser_still_prints_the_link(tmp_path: Path) -> None:
    out = io.StringIO()
    fake = FakeServer([GRANTED])

    def broken(_: str) -> bool:
        raise RuntimeError("no display")

    token = device.sign_in(
        URL, http=fake.client(), name="pc", out=out, open_browser=broken, sleep=lambda _: None
    )
    assert token == TOKEN and f"{URL}/device?code=BCDF-GHJK" in out.getvalue()


def test_asks_the_address_once_then_remembers_it(tmp_path: Path) -> None:
    env = _home(tmp_path)
    asked: list[str] = []

    def ask(prompt: str) -> str:
        asked.append(prompt)
        return URL + "/api/mcp"

    code, *_ = _login(FakeServer([GRANTED]), env, argv=[], ask=ask)
    assert code == 0 and len(asked) == 1
    code, *_ = _login(FakeServer([GRANTED]), env, argv=[], ask=ask)
    assert code == 0 and len(asked) == 1


def test_an_older_secflash_says_to_use_a_token(tmp_path: Path) -> None:
    code, text, *_ = _login(FakeServer([GRANTED], start_status=404), _home(tmp_path))
    assert code == 1 and "secflash login --token" in text
    code, text, *_ = _login(FakeServer([GRANTED], start_status=429), _home(tmp_path))
    assert code == 1 and "Too many sign-ins." in text


def test_a_foreign_link_is_not_opened() -> None:
    assert device.link_for(URL, "javascript:alert(1)", "BCDF-GHJK") == (
        f"{URL}/device?code=BCDF-GHJK"
    )


def test_token_from_stdin_for_ci(tmp_path: Path) -> None:
    fake = FakeServer([GRANTED])
    code, text, slept, opened, store = _login(
        fake, _home(tmp_path), argv=["--url", URL, "--token"], stdin=io.StringIO(TOKEN + "\n")
    )
    assert code == 0 and store.saved == {"token": TOKEN} and TOKEN not in text
    assert fake.started == [] and opened == [] and slept == []
