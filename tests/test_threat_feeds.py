"""Tests for reading OSV on a fake bucket: the change list stops at the last time seen, a backlog
comes oldest first, cut between timestamps, an unchanged list is one conditional request, records by
id, the query for one package, and parsing a record with its severity from each place OSV keeps it.
Uses: worker.jobs.threats (osv, severity), tests.threat_fakes, respx, httpx. Used by: pytest.
"""

import json
from collections.abc import Iterator

import httpx
import pytest
import respx

from tests.threat_fakes import FakeOsv, record
from worker.jobs.threats import osv, severity


@pytest.fixture
def client() -> Iterator[httpx.Client]:
    with httpx.Client() as c:
        yield c


def csv_response(*rows: str) -> httpx.Response:
    return httpx.Response(200, text="\n".join(rows) + "\n", headers={"ETag": '"v2"'})


def test_times_compare_whatever_their_digits() -> None:
    assert osv.stamp("2026-11-05T23:15:04.85Z") > osv.stamp("2026-11-05T23:15:04.849254383Z")
    assert osv.stamp("2026-11-05T23:15:04Z") < osv.stamp("2026-11-05T23:15:04.000000001Z")


@respx.mock
def test_the_list_stops_at_the_last_time_seen(client: httpx.Client) -> None:
    respx.get(f"{osv.BUCKET}/npm/modified_id.csv").mock(
        return_value=csv_response(
            "2026-11-05T12:00:00.5Z,GHSA-new",
            "2026-11-05T11:00:00.5Z,MAL-2026-1",
            "2026-11-05T10:00:00.5Z,GHSA-seen",
            "2026-11-04T10:00:00.5Z,GHSA-old",
        )
    )
    out = osv.read_changes(client, "npm", since=osv.stamp("2026-11-05T10:00:00.5Z"))
    assert [i for _, i in out.ids] == ["MAL-2026-1", "GHSA-new"]  # oldest first
    assert out.cursor == osv.stamp("2026-11-05T12:00:00.5Z")
    assert out.etag == '"v2"' and not out.behind and not out.unchanged


@respx.mock
def test_an_unchanged_list_is_one_conditional_request(client: httpx.Client) -> None:
    route = respx.get(f"{osv.BUCKET}/npm/modified_id.csv").mock(return_value=httpx.Response(304))
    out = osv.read_changes(client, "npm", since="x", etag='"v1"')
    assert out.unchanged and out.ids == []
    assert route.calls[0].request.headers["if-none-match"] == '"v1"'


@respx.mock
def test_a_big_backlog_comes_oldest_first_and_is_cut_between_timestamps(
    client: httpx.Client,
) -> None:
    respx.get(f"{osv.BUCKET}/npm/modified_id.csv").mock(
        return_value=csv_response(
            "2026-11-05T14:00:00Z,E",
            "2026-11-05T13:00:00Z,D",
            "2026-11-05T12:00:00Z,C",
            "2026-11-05T12:00:00Z,B",
            "2026-11-05T11:00:00Z,A",
        )
    )
    whole = osv.read_changes(client, "npm", since="2026-11-01", cap=3)
    assert [i for _, i in whole.ids] == ["A", "B", "C"] and whole.behind
    cut = osv.read_changes(client, "npm", since="2026-11-01", cap=2)
    # C shares B's time and didn't fit: B waits with it, so the cursor can't skip either.
    assert [i for _, i in cut.ids] == ["A"]
    assert cut.cursor == osv.stamp("2026-11-05T11:00:00Z")
    assert cut.behind and cut.etag == ""  # the next run must read the list again


@respx.mock
def test_a_failed_list_raises(client: httpx.Client) -> None:
    respx.get(f"{osv.BUCKET}/npm/modified_id.csv").mock(return_value=httpx.Response(503))
    with pytest.raises(osv.OsvError, match="503"):
        osv.read_changes(client, "npm", since="x")


@respx.mock
def test_records_come_by_id_and_a_gone_one_is_skipped(client: httpx.Client) -> None:
    fake = FakeOsv()
    fake.add(record("GHSA-a"))
    fake.mount()
    got = dict(osv.fetch_records(client, "npm", ["GHSA-a", "GHSA-gone"]))
    assert got["GHSA-a"]["id"] == "GHSA-a" and got["GHSA-gone"] is None


@respx.mock
def test_a_failed_record_stops_the_run_for_that_feed(client: httpx.Client) -> None:
    respx.get(url__regex=r".*\.json$").mock(return_value=httpx.Response(500))
    with pytest.raises(osv.OsvError):
        list(osv.fetch_records(client, "npm", ["GHSA-a"]))


def test_a_strange_id_never_reaches_the_bucket(client: httpx.Client) -> None:
    assert list(osv.fetch_records(client, "npm", ["../../secret"])) == [("../../secret", None)]


@respx.mock
def test_the_query_asks_about_one_package_and_version(client: httpx.Client) -> None:
    route = respx.post(osv.QUERY_URL).mock(
        return_value=httpx.Response(
            200, json={"results": [{"vulns": [{"id": "GHSA-a", "modified": "x"}, {"id": "MAL-1"}]}]}
        )
    )
    assert osv.query(client, "npm", "lodash", "4.17.20") == {"GHSA-a", "MAL-1"}
    assert route.calls[0].request.content == (
        b'{"queries":[{"package":{"name":"lodash","ecosystem":"npm"},"version":"4.17.20"}]}'
    )


@respx.mock
def test_the_query_follows_pages_and_drops_gos_v(client: httpx.Client) -> None:
    route = respx.post(osv.QUERY_URL).mock(
        side_effect=[
            httpx.Response(
                200, json={"results": [{"vulns": [{"id": "A"}], "next_page_token": "t"}]}
            ),
            httpx.Response(200, json={"results": [{"vulns": [{"id": "B"}]}]}),
        ]
    )
    assert osv.query(client, "Go", "github.com/x/y", "v1.2.3") == {"A", "B"}
    assert b'"version":"1.2.3"' in route.calls[0].request.content
    assert b'"page_token":"t"' in route.calls[1].request.content


def test_a_record_parses_with_its_package_and_fixed_version() -> None:
    adv = osv.parse_record(
        record("GHSA-a", aliases=["CVE-2026-1234"], fixed="4.17.21", severity="MODERATE")
    )
    assert adv.id == "GHSA-a" and adv.kind == "package" and adv.severity == "medium"
    assert adv.cves == ["CVE-2026-1234"]
    assert adv.title == "Hole in lodash"
    assert [(a.ecosystem, a.name, a.fixed) for a in adv.packages] == [
        ("npm", "lodash", ["4.17.21"])
    ]


def test_a_mal_record_is_malicious_and_critical() -> None:
    adv = osv.parse_record(record("MAL-2026-1", fixed=None, severity=None))
    assert adv.kind == "malicious" and adv.severity == "critical"
    assert adv.packages[0].fixed == []


def test_upstream_cves_count_and_a_withdrawn_record_says_so() -> None:
    adv = osv.parse_record(
        record(
            "DEBIAN-CVE-2026-6385",
            "ffmpeg",
            "Debian:12",
            severity=None,
            upstream=["CVE-2026-6385"],
            withdrawn="2026-11-05T00:00:00Z",
        )
    )
    assert adv.cves == ["CVE-2026-6385"] and adv.withdrawn


def test_a_record_without_a_summary_uses_the_details() -> None:
    doc = record("USN-1", summary="", details="First line of the details.\nMore.")
    assert osv.parse_record(doc).title == "First line of the details."


@pytest.mark.parametrize(
    ("doc", "want"),
    [
        ({"database_specific": {"severity": "CRITICAL"}}, "critical"),
        ({"database_specific": {"severity": "MODERATE"}}, "medium"),
        ({"severity": [{"type": "Ubuntu", "score": "high"}]}, "high"),
        (
            {
                "severity": [
                    {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
                ]
            },
            "critical",
        ),
        (
            {
                "severity": [
                    {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"}
                ]
            },
            "medium",
        ),
        ({"affected": [{"ecosystem_specific": {"severity": "LOW"}}]}, "low"),
        ({"affected": [{"ecosystem_specific": {"urgency": "high"}}]}, "high"),
        ({"affected": [{"ecosystem_specific": {"urgency": "not yet assigned"}}]}, "unknown"),
        ({}, "unknown"),
        ({"severity": [{"type": "CVSS_V3", "score": "nonsense"}]}, "unknown"),
    ],
)
def test_severity_comes_from_wherever_osv_keeps_it(doc: dict, want: str) -> None:
    assert severity.of_record(doc) == want


def test_cvss_scores_match_the_published_examples() -> None:
    # The specification's Log4Shell and a changed-scope example.
    assert severity.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert severity.cvss3("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N") == 5.4
    assert severity.cvss3("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N") == 5.5
    assert severity.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0
    assert severity.cvss3("CVSS:3.1/AV:N") is None


def test_a_slimmed_record_parses_the_same_and_drops_its_bulk() -> None:
    doc = {
        "id": "DSA-1-1",
        "aliases": ["CVE-2026-0001"],
        "details": "A kernel hole.\nA long story follows.",
        "references": [{"url": "https://example.org/a"}] * 500,
        "database_specific": {"severity": "HIGH", "notes": "x" * 10_000},
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [
            {
                "package": {"ecosystem": "Debian:12", "name": "linux"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "6.1.99"}]}
                ],
                "versions": [f"6.1.{n}" for n in range(5000)],
                "ecosystem_specific": {"urgency": "high", "binaries": ["linux-image"] * 2000},
            }
        ],
    }
    whole = osv.parse_record(json.loads(json.dumps(doc)))
    slim = osv._slim(json.loads(json.dumps(doc)))
    assert osv.parse_record(slim) == whole
    assert "versions" not in slim["affected"][0] and "references" not in slim
    assert slim["affected"][0]["ecosystem_specific"] == {"urgency": "high"}
    assert len(json.dumps(slim)) < len(json.dumps(doc)) / 50
