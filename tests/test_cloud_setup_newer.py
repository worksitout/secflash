"""Tests for "a newer tag has N fewer" on a base image. No registry is asked and no image is
downloaded: the registry is an httpx MockTransport and Trivy a fake answering per image. Covered:
how a tag list is asked for (fixed hosts, an anonymous token sent only to its registry, no
redirects, pages only on the same host, caps, registries with no list), which newer tags are read
and how many per scan, that only tags with fewer holes are listed (the fewest first), that a
failing tag list or tag read leaves the image's own row as it was, and the issue's fix text and
evidence.

Uses: worker.jobs.cloud_setup (images, tag_list), httpx. Used by: pytest.
"""

import json
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest

from worker.jobs import cloud_setup
from worker.jobs.cloud_setup import images, tag_list

REPO, SHA = "me/shop", "abc123def4567890"
REAL_RUN = images.run_trivy  # read at import, before conftest's fixtures swap them
REAL_LIST = tag_list.list_tags
SAFE = "\nUSER app\nHEALTHCHECK CMD true\n"
HUB = "docker.io/library/"
NODE_TAGS = ["latest", "20-slim", "22-slim", "24-slim", "25-slim", "20-bookworm", "20-trixie",
             "24-bookworm", "26-rc-slim"]  # fmt: skip
PYTHON_TAGS = ["3.12-slim-bookworm", "3.12-slim-trixie", "3.14-slim-bookworm"]


def _report(holes: int, system: str = "12.5") -> dict[str, Any]:
    """An image with `holes` medium holes that have a fix, two per package."""
    vulns = [
        {
            "VulnerabilityID": f"CVE-2024-{n:04d}",
            "PkgName": f"lib{n // 2}",
            "InstalledVersion": "1.0-1",
            "FixedVersion": "1.0-2",
            "Severity": "MEDIUM",
        }
        for n in range(holes)
    ]
    return {
        "Metadata": {"OS": {"Family": "debian", "Name": system}},
        "Results": [{"Vulnerabilities": vulns}],
    }


class FakeTrivy:
    """Stands in for subprocess.run inside images.py: one report per image, by its full name."""

    def __init__(self, reports: dict[str, dict[str, Any] | None]) -> None:
        self.reports = reports
        self.read: list[str] = []

    def __call__(self, cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        self.read.append(cmd[-1])
        report = self.reports.get(cmd[-1])
        if report is None:
            return subprocess.CompletedProcess(cmd, 1, "", "FATAL MANIFEST_UNKNOWN")
        return subprocess.CompletedProcess(cmd, 0, json.dumps(report), "")


class Tags:
    """Stands in for tag_list.list_tags."""

    def __init__(self, by_path: dict[str, list[str]]) -> None:
        self.by_path = by_path
        self.asked: list[tuple[str, str]] = []

    def __call__(self, registry: str, path: str) -> list[str]:
        self.asked.append((registry, path))
        return self.by_path[path]


@pytest.fixture
def setup(monkeypatch: pytest.MonkeyPatch) -> Any:
    def make(reports: dict[str, dict[str, Any] | None], tags: Any) -> FakeTrivy:
        fake = FakeTrivy(reports)
        monkeypatch.setattr(images, "run_trivy", REAL_RUN)
        monkeypatch.setattr(images.shutil, "which", lambda name: f"/usr/local/bin/{name}")
        monkeypatch.setattr(images.subprocess, "run", fake)
        monkeypatch.setattr(images, "exploited_cves", lambda cves: set())
        monkeypatch.setattr(tag_list, "list_tags", tags)
        return fake

    return make


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _scan(tmp_path: Path) -> cloud_setup.SetupScan:
    return cloud_setup.scan(tmp_path / "repo", REPO, SHA, [], [], [], tmp_path)


# --- the tag list ---


class Registry:
    """A fake registry behind httpx: records every request, answers from `routes`."""

    def __init__(self, routes: dict[str, httpx.Response]) -> None:
        self.routes = routes
        self.seen: list[httpx.Request] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        return self.routes.get(str(request.url), httpx.Response(404))

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def client() -> httpx.Client:
            return httpx.Client(
                transport=httpx.MockTransport(self.handle),
                headers=tag_list.HEADERS,
                follow_redirects=False,
            )

        monkeypatch.setattr(tag_list, "_client", client)


HUB_TOKEN = (
    "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/node:pull"
)
HUB_LIST = "https://registry-1.docker.io/v2/library/node/tags/list?n=1000"


def test_docker_hub_gets_an_anonymous_token_and_reads_every_page(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DOCKER_AUTH_CONFIG", "a-registry-login")
    page2 = "/v2/library/node/tags/list?n=1000&last=20-slim"
    registry = Registry(
        {
            HUB_TOKEN: httpx.Response(200, json={"token": "anon"}),
            HUB_LIST: httpx.Response(
                200,
                json={"name": "library/node", "tags": ["18", "20-slim", 7, "bad tag", "-x"]},
                headers={"Link": f'<{page2}>; rel="next"'},
            ),
            "https://registry-1.docker.io" + page2: httpx.Response(200, json={"tags": ["24-slim"]}),
        }
    )
    registry.install(monkeypatch)
    assert REAL_LIST("docker.io", "library/node") == ["18", "20-slim", "24-slim"]
    token, first, second = registry.seen
    assert str(token.url) == HUB_TOKEN and "authorization" not in token.headers
    assert first.headers["authorization"] == second.headers["authorization"] == "Bearer anon"
    assert all(r.method == "GET" and "cookie" not in r.headers for r in registry.seen)
    assert {r.url.host for r in registry.seen} == {"auth.docker.io", "registry-1.docker.io"}


def test_a_registry_that_needs_no_token_is_asked_directly(monkeypatch: pytest.MonkeyPatch) -> None:
    url = "https://mcr.microsoft.com/v2/dotnet/aspnet/tags/list?n=1000"
    registry = Registry({url: httpx.Response(200, json={"tags": ["8.0", "9.0"]})})
    registry.install(monkeypatch)
    assert REAL_LIST("mcr.microsoft.com", "dotnet/aspnet") == ["8.0", "9.0"]
    (only,) = registry.seen
    assert "authorization" not in only.headers


@pytest.mark.parametrize(
    "link",
    [
        '<https://evil.example/v2/library/node/tags/list?last=x>; rel="next"',
        '<//evil.example/v2/x>; rel="next"',
        '</other/path>; rel="next"',
        '<https://registry-1.docker.io.evil.example/v2/x>; rel="next"',
    ],
)
def test_a_next_page_on_another_host_is_never_asked(
    monkeypatch: pytest.MonkeyPatch, link: str
) -> None:
    registry = Registry(
        {
            HUB_TOKEN: httpx.Response(200, json={"token": "anon"}),
            HUB_LIST: httpx.Response(200, json={"tags": ["20-slim"]}, headers={"Link": link}),
        }
    )
    registry.install(monkeypatch)
    assert REAL_LIST("docker.io", "library/node") == ["20-slim"]
    assert len(registry.seen) == 2


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(302, headers={"Location": "https://evil.example/tags"}),
        httpx.Response(401, json={"errors": []}),
        httpx.Response(429),
        httpx.Response(200, content=b"not json"),
        httpx.Response(200, json=["a", "list"]),
        httpx.Response(200, json={"tags": None}),
        httpx.Response(200, content=b'{"tags": ["' + b"a" * tag_list.MAX_BYTES + b'"]}'),
    ],
)
def test_a_list_that_cant_be_had_is_empty(
    monkeypatch: pytest.MonkeyPatch, answer: httpx.Response
) -> None:
    registry = Registry({HUB_TOKEN: httpx.Response(200, json={"token": "anon"}), HUB_LIST: answer})
    registry.install(monkeypatch)
    assert REAL_LIST("docker.io", "library/node") == []
    assert len(registry.seen) == 2  # a redirect isn't followed


def test_no_token_no_list_and_a_registry_down_is_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    registry = Registry({HUB_TOKEN: httpx.Response(200, json={"token": ""})})
    registry.install(monkeypatch)
    assert REAL_LIST("docker.io", "library/node") == []
    assert len(registry.seen) == 1

    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route", request=request)

    monkeypatch.setattr(registry, "handle", down)
    assert REAL_LIST("ghcr.io", "owner/app") == []


def test_only_the_allow_listed_registries_have_a_source(monkeypatch: pytest.MonkeyPatch) -> None:
    registry = Registry({})
    registry.install(monkeypatch)
    assert REAL_LIST("registry.internal.example", "team/app") == []
    assert registry.seen == []
    assert set(tag_list.SOURCES) == set(images.REGISTRIES.values())
    for name, source in tag_list.SOURCES.items():
        hosts = {httpx.URL(source.api).host}
        hosts |= {httpx.URL(source.token).host} if source.token else set()
        # Each registry's own host; Docker Hub's token comes from its own auth host.
        assert hosts <= {name, "registry-1.docker.io", "auth.docker.io"}
        assert source.api.startswith("https://")
        assert not source.token or source.token.startswith("https://")


def test_pages_stop_at_the_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    class Endless(Registry):
        def handle(self, request: httpx.Request) -> httpx.Response:
            self.seen.append(request)
            at = len(self.seen)
            link = f'</v2/a/b/tags/list?last={at}>; rel="next"'
            return httpx.Response(200, json={"tags": [f"1.{at}"]}, headers={"Link": link})

    registry = Endless({})
    registry.install(monkeypatch)
    assert len(REAL_LIST("mcr.microsoft.com", "a/b")) == tag_list.MAX_PAGES


# --- the comparison inside a scan ---


def test_the_row_and_the_issue_name_the_newer_tag_and_how_many_fewer(
    setup: Any, tmp_path: Path
) -> None:
    tags = Tags({"library/node": NODE_TAGS})
    trivy = setup(
        {HUB + "node:20-slim": _report(65), HUB + "node:24-slim": _report(12, "13.1")}, tags
    )
    _write(tmp_path / "repo", "Dockerfile", "FROM node:20-slim" + SAFE)
    scan = _scan(tmp_path)
    # Node's even majors are the long-term ones: 24, not 25; the pre-release is never asked for.
    assert trivy.read == [HUB + "node:20-slim", HUB + "node:24-slim"]
    assert tags.asked == [("docker.io", "library/node")]
    (row,) = scan.data["images"]
    assert (row["image"], row["state"], row["advisories"]) == ("node:20-slim", "scanned", 65)
    assert row["newer"] == [
        {
            "image": "node:24-slim",
            "os": "debian 13.1",
            "advisories": 12,
            "packages": 6,
            "fewer": 53,
            "exploited": 0,
        }
    ]
    (found,) = scan.findings
    assert (found.check_id, found.location) == ("code.image.holes", "me/shop/Dockerfile#base-image")
    assert found.title == "node:20-slim: 33 packages with known holes (Dockerfile)"
    assert found.fix.startswith(
        "Change FROM to node:24-slim: it has 12 known holes with a fix, 53 fewer than "
        "node:20-slim. Move FROM to a newer tag of the same image and rebuild."
    )
    assert found.evidence["newer"] == [{"image": "node:24-slim", "advisories": 12, "fewer": 53}]
    assert scan.status == "ran: 1 file, 1 found, 1 of 1 base images read"


@pytest.mark.parametrize(
    ("holes", "says"),
    [(0, "it has no known holes with a fix, 3 fewer"), (1, "it has 1 known hole with a fix, 2")],
)
def test_the_fix_counts_in_plain_words(setup: Any, tmp_path: Path, holes: int, says: str) -> None:
    reports = {HUB + "node:20-slim": _report(3), HUB + "node:24-slim": _report(holes)}
    setup(reports, Tags({"library/node": NODE_TAGS}))
    _write(tmp_path / "repo", "Dockerfile", "FROM node:20-slim" + SAFE)
    (found,) = _scan(tmp_path).findings
    assert says in found.fix


def test_both_picks_are_read_and_the_one_with_fewest_holes_comes_first(
    setup: Any, tmp_path: Path
) -> None:
    reports = {
        HUB + "node:20-bookworm": _report(40),
        HUB + "node:20-trixie": _report(30),
        HUB + "node:24-bookworm": _report(8),
    }
    trivy = setup(reports, Tags({"library/node": NODE_TAGS}))
    _write(tmp_path / "repo", "Dockerfile", "FROM node:20-bookworm" + SAFE)
    scan = _scan(tmp_path)
    assert trivy.read[1:] == [HUB + "node:20-trixie", HUB + "node:24-bookworm"]
    (row,) = scan.data["images"]
    assert [(n["image"], n["fewer"]) for n in row["newer"]] == [
        ("node:24-bookworm", 32),
        ("node:20-trixie", 10),
    ]
    assert scan.findings[0].fix.startswith("Change FROM to node:24-bookworm: it has 8 known")


@pytest.mark.parametrize("holes", [65, 70])
def test_a_newer_tag_with_as_many_holes_or_more_is_left_out(
    setup: Any, tmp_path: Path, holes: int
) -> None:
    reports = {HUB + "node:20-slim": _report(65), HUB + "node:24-slim": _report(holes)}
    trivy = setup(reports, Tags({"library/node": NODE_TAGS}))
    _write(tmp_path / "repo", "Dockerfile", "FROM node:20-slim" + SAFE)
    scan = _scan(tmp_path)
    assert len(trivy.read) == 2
    assert scan.data["images"][0]["newer"] == []
    (found,) = scan.findings
    assert found.fix.startswith("Move FROM to a newer tag") and "newer" not in found.evidence


def test_two_extra_reads_per_scan_and_no_more(setup: Any, tmp_path: Path) -> None:
    reports = {
        HUB + "node:20-bookworm": _report(40),
        HUB + "node:20-trixie": _report(30),
        HUB + "node:24-bookworm": _report(8),
        HUB + "python:3.12-slim-bookworm": _report(20),
        HUB + "python:3.12-slim-trixie": _report(2),
        HUB + "python:3.14-slim-bookworm": _report(2),
    }
    tags = Tags({"library/node": NODE_TAGS, "library/python": PYTHON_TAGS})
    trivy = setup(reports, tags)
    repo = tmp_path / "repo"
    _write(repo, "Dockerfile", "FROM node:20-bookworm" + SAFE)
    _write(repo, "jobs/Dockerfile", "FROM python:3.12-slim-bookworm" + SAFE)
    _write(repo, "web/Dockerfile", "FROM node:20-bookworm" + SAFE)
    scan = _scan(tmp_path)
    assert trivy.read == [
        HUB + "node:20-bookworm",
        HUB + "node:20-trixie",
        HUB + "node:24-bookworm",
        HUB + "python:3.12-slim-bookworm",
    ]
    assert len(trivy.read) - 2 == images.MAX_NEWER == 2
    # The budget is spent: the second image's tags aren't even listed.
    assert tags.asked == [("docker.io", "library/node")]
    first, second, third = scan.data["images"]
    assert len(first["newer"]) == 2 and "newer" not in second
    # The same image in another Dockerfile shares the one comparison.
    assert third["newer"] == first["newer"]
    assert [f.fix.startswith("Change FROM to") for f in scan.findings] == [True, False, True]
    assert scan.status == "ran: 3 files, 3 found, 3 of 3 base images read"


def test_what_the_first_image_leaves_over_goes_to_the_next(setup: Any, tmp_path: Path) -> None:
    reports = {
        HUB + "alpine:3.20": {"Results": []},  # no holes: nothing to compare
        HUB + "node:20-slim": _report(10),
        HUB + "node:24-slim": _report(4),
        HUB + "python:3.12-slim-bookworm": _report(20),
        HUB + "python:3.12-slim-trixie": _report(2),
    }
    tags = Tags({"library/node": NODE_TAGS, "library/python": PYTHON_TAGS})
    trivy = setup(reports, tags)
    repo = tmp_path / "repo"
    _write(repo, "a/Dockerfile", "FROM alpine:3.20" + SAFE)
    _write(repo, "b/Dockerfile", "FROM node:20-slim" + SAFE)
    _write(repo, "c/Dockerfile", "FROM python:3.12-slim-bookworm" + SAFE)
    scan = _scan(tmp_path)
    assert trivy.read[-3:] == [
        HUB + "node:24-slim",
        HUB + "python:3.12-slim-bookworm",
        HUB + "python:3.12-slim-trixie",
    ]
    assert len(trivy.read) == 5
    clean, node, python = scan.data["images"]
    assert "newer" not in clean
    assert [n["image"] for n in node["newer"]] == ["node:24-slim"]
    assert [n["image"] for n in python["newer"]] == ["python:3.12-slim-trixie"]


def _without_newer(scan: cloud_setup.SetupScan) -> tuple[Any, ...]:
    rows = [{k: v for k, v in row.items() if k != "newer"} for row in scan.data["images"]]
    found = [(f.check_id, f.location, f.title, f.summary, f.severity) for f in scan.findings]
    return rows, found, scan.status, scan.images_unread


def test_a_failing_tag_list_or_tag_read_leaves_the_row_as_it_was(
    setup: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reports = {HUB + "node:20-bookworm": _report(40), HUB + "node:24-bookworm": _report(8)}
    _write(tmp_path / "repo", "Dockerfile", "FROM node:20-bookworm" + SAFE)
    setup(reports, Tags({"library/node": []}))
    plain = _scan(tmp_path)
    assert plain.data["images"][0]["newer"] == []
    steps = plain.findings[0].fix

    def broken(registry: str, path: str) -> list[str]:
        raise RuntimeError("registry on fire")

    trivy = setup(reports, broken)
    scan = _scan(tmp_path)
    assert trivy.read == [HUB + "node:20-bookworm"]
    assert _without_newer(scan) == _without_newer(plain)
    assert scan.data["images"][0]["newer"] == [] and scan.findings[0].fix == steps

    # One newer tag can't be read (Trivy fails on it): dropped, the other still counts.
    trivy = setup(reports, Tags({"library/node": NODE_TAGS}))
    scan = _scan(tmp_path)
    assert trivy.read[1:] == [HUB + "node:20-trixie", HUB + "node:24-bookworm"]
    assert _without_newer(scan) == _without_newer(plain)
    assert [n["image"] for n in scan.data["images"][0]["newer"]] == ["node:24-bookworm"]

    # Reading a newer tag blows up outright: still the same row, nothing listed.
    real = images.scan_image

    def explode(image: str, scratch: Path) -> dict[str, Any]:
        if image != "node:20-bookworm":
            raise OSError("disk full")
        return real(image, scratch)

    monkeypatch.setattr(images, "scan_image", explode)
    scan = _scan(tmp_path)
    assert _without_newer(scan) == _without_newer(plain)
    assert scan.data["images"][0]["newer"] == [] and scan.findings[0].fix == steps


@pytest.mark.parametrize(
    "image", ["node", "node:latest", "node:lts-slim", "node:26-rc-slim", "node@sha256:" + "a" * 64]
)
def test_no_tag_latest_a_digest_or_a_name_asks_for_no_list(
    setup: Any, tmp_path: Path, image: str
) -> None:
    full = images.parse_ref(image).full
    tags = Tags({"library/node": NODE_TAGS})
    trivy = setup({full: _report(9)}, tags)
    _write(tmp_path / "repo", "Dockerfile", f"FROM {image}" + SAFE)
    scan = _scan(tmp_path)
    assert trivy.read == [full] and tags.asked == []
    assert scan.data["images"][0]["newer"] == []
