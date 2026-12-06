"""Tests for the visitor data map's pure parts: the known-value search (plain, encoded, Base64,
hashed), every tool's decoder against its sample requests, the generic look at a request no tool
knows, the merge into the stored map with its flags, and the findings. No browser.

Uses: worker.jobs.data_map, tests/fixtures/data_map/samples.json. Used by: pytest.
"""

import base64
import gzip
import hashlib
import json
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest

from core.codes import resolve
from worker.jobs.data_map import build as build_mod
from worker.jobs.data_map.analyse import analyse, carries_id
from worker.jobs.data_map.build import build
from worker.jobs.data_map.capture import Sent
from worker.jobs.data_map.decode import decode, google_consent, tool_for_request, tool_for_script
from worker.jobs.data_map.findings import data_map_findings
from worker.jobs.data_map.known import Known, known_values
from worker.jobs.data_map.tools import TOOLS

SAMPLES = json.loads(
    (Path(__file__).parent / "fixtures" / "data_map" / "samples.json").read_text(encoding="utf-8")
)
EMAIL = "Canary.User@secflash.test"
APP = "shop.example"
PAGE = "https://shop.example/account/48213"


def _sent(url: str, body: bytes = b"", chain: tuple[str, ...] = (), referer: str = "") -> Sent:
    host = url.split("/")[2]
    return Sent(
        url=url,
        method="POST" if body else "GET",
        host=host,
        referer=referer,
        body=body,
        chain=chain,
    )


def _packed(sample: dict[str, Any]) -> bytes:
    body = sample.get("body", "")
    raw = body.encode() if isinstance(body, str) else json.dumps(body).encode()
    if sample.get("pack") == "gzip":
        return gzip.compress(raw)
    if sample.get("pack") == "form_base64":
        return b"data=" + quote(base64.b64encode(raw).decode()).encode()
    return raw


def test_known_value_is_found_however_it_is_sent() -> None:
    known = Known.of("email", EMAIL)
    assert known is not None
    digest = {
        f: hashlib.new(f, EMAIL.lower().encode()).hexdigest() for f in ("sha256", "sha1", "md5")
    }
    inside = base64.b64encode(json.dumps({"a": 1, "email": EMAIL, "z": "tail"}).encode()).decode()
    cases = {
        f"https://t.example/c?e={EMAIL}": "plain",
        "https://t.example/c?e=canary.user%40secflash.test": "url_encoded",
        f"https://t.example/c?h={digest['sha256']}": "sha256",
        f"https://t.example/c?h={digest['sha1'].upper()}": "sha1",
        f"https://t.example/c?h={digest['md5']}": "md5",
        f"https://t.example/c?d={base64.b64encode(EMAIL.encode()).decode()}": "base64",
        f"https://t.example/c?d={quote(inside)}": "base64",  # at an offset inside a longer text
        "https://t.example/c?e=someone.else%40secflash.test": None,
    }
    for text, form in cases.items():
        assert known.found_in(text) == form, text
    assert known_values({"email": "a@b", "user_id": None}) == []  # too short, or not set


@pytest.mark.parametrize("tool_id", sorted(k for k in SAMPLES if not k.startswith("_")))
def test_each_tool_decodes_its_samples(tool_id: str) -> None:
    tool = next(t for t in TOOLS if t.id == tool_id)
    for sample in SAMPLES[tool_id]:
        assert tool_for_request(TOOLS, sample["url"]) is tool, sample["url"]
        body = _packed(sample)
        got = [[d.kind, d.form, d.field] for d in decode(tool, sample["url"], body)]
        assert sorted(got) == sorted(sample["expect"]), sample["url"]
        assert google_consent(tool, sample["url"], body) == sample.get("consent")


def test_every_tool_has_samples_or_is_a_sender_only() -> None:
    for tool in TOOLS:
        assert tool.docs.startswith("https://")
        assert tool.id in SAMPLES or not tool.requests, tool.id
    gtm = tool_for_script(TOOLS, "https://www.googletagmanager.com/gtm.js?id=GTM-TEST")
    assert gtm is not None and gtm.name == "Google Tag Manager"
    assert tool_for_request(TOOLS, "https://evil.example/g/collect?cid=1") is None


def test_page_address_with_an_id() -> None:
    assert carries_id(PAGE)
    assert carries_id("https://s.example/reset?email=a%40b.example")
    assert carries_id("https://s.example/o/3f2b8c1e-9d4a-4f6b-8a1c-2e5d7f9b0c3a")
    assert not carries_id("https://s.example/blog/2024/05/hello")
    assert not carries_id("https://s.example/pricing?utm_source=x")


def _map(extra: list[Sent] | None = None, cookies: list[dict[str, Any]] | None = None) -> Any:
    gtm = "https://www.googletagmanager.com/gtm.js"
    pixel = "https://connect.facebook.net/en_US/fbevents.js"
    digest = hashlib.sha256(EMAIL.lower().encode()).hexdigest()
    before = [
        _sent(f"https://www.facebook.com/tr/?id=1&ev=PageView&ud[em]={digest}", chain=(gtm, pixel)),
        _sent(
            f"https://region1.google-analytics.com/g/collect?cid=1.2&gcs=G100&dl={quote(PAGE)}",
            chain=(gtm,),
        ),
        _sent("https://fonts.gstatic.com/s/a.woff2"),
        *(extra or []),
    ]
    known = known_values({"email": EMAIL})
    args = {"app_host": APP, "known": known, "cookies": cookies or []}
    sightings = analyse(before, page_url=PAGE, phase="before", **args)
    sightings += analyse(before[1:2], page_url=PAGE, phase="after_no", **args)
    return build(
        sightings,
        app_host=APP,
        host_ips={},
        consent={"banner": "found", "said_no": True, "said_yes": False},
        searched=["email"],
        skipped=0,
    )


def test_map_names_senders_proof_and_flags() -> None:
    data = _map()
    flows = {(f["destination"], f["kind"]): f for f in data["flows"]}
    proven = flows[("tool:meta_pixel", "email")]
    assert proven["proof"] == "proven" and proven["hashed"] and proven["form"] == "sha256"
    assert proven["sender"] == "tool:meta_pixel" and proven["source"] == "user"
    assert build_mod.TO_ADVERTISER in proven["flags"]
    meta = next(s for s in data["senders"] if s["id"] == "tool:meta_pixel")
    assert meta["via"] == ["Google Tag Manager"] and meta["script"].endswith("fbevents.js")
    ga_id = flows[("tool:ga4", "page_address_id")]
    assert ga_id["proof"] == "seen" and build_mod.ID_IN_ADDRESS in ga_id["flags"]
    visitor = flows[("tool:ga4", "visitor_id")]
    assert visitor["phases"] == ["before", "after_no"]
    assert {build_mod.AFTER_NO, build_mod.BEFORE_CHOICE} <= set(visitor["flags"])
    ga = next(d for d in data["destinations"] if d["id"] == "tool:ga4")
    assert ga["google_consent"]["after_no"] == {"ads": "denied", "analytics": "denied"}
    # Fonts: only the IP address, sent by the page itself, nothing to look at.
    fonts = next(f for f in data["flows"] if f["destination"].startswith("company:Google Fonts"))
    assert fonts["kind"] == "ip" and fonts["sender"] == "own" and fonts["flags"] == []
    # Nothing stored holds the value or a hash of it.
    stored = json.dumps(data).lower()
    assert (
        "canary" not in stored and hashlib.sha256(EMAIL.lower().encode()).hexdigest() not in stored
    )


def test_unknown_tool_is_still_seen_and_never_guessed() -> None:
    cookies = [{"name": "_vid", "value": "vid-7f3a9c2e51b0", "domain": APP}]
    body = json.dumps({"v": "vid-7f3a9c2e51b0", "mail": "other.person@mail.example"}).encode()
    script = "https://cdn.unknown-tracker.example/t.js"
    data = _map([_sent("https://collect.unknown-tracker.example/x", body, (script,))], cookies)
    dest = next(d for d in data["destinations"] if d["unknown"])
    assert dest["unknown"] and dest["name"] == "collect.unknown-tracker.example"
    assert dest["company"] == "" and dest["category"] == ""
    kinds = {f["kind"]: f for f in data["flows"] if f["destination"] == dest["id"]}
    assert set(kinds) == {"ip", "visitor_id", "email"}
    assert all(f["proof"] == "seen" for f in kinds.values())
    assert kinds["visitor_id"]["where"] == ["cookie _vid"]
    assert "other.person" not in json.dumps(data)


def test_findings_have_their_own_codes() -> None:
    found = data_map_findings("https://shop.example", _map())
    by_check = {f.check_id for f in found}
    assert by_check == {
        "privacy.personal_data_to_advertiser",
        "privacy.sent_after_no",
        "privacy.sent_before_choice",
        "privacy.id_in_page_address",
    }
    codes = {resolve(c, "page_visit").code for c in by_check}
    assert codes == {"SF-SEC-505", "SF-SEC-506", "SF-SEC-507", "SF-SEC-508"}
    one = next(f for f in found if f.check_id == "privacy.personal_data_to_advertiser")
    assert one.location == "https://shop.example/#data-map=tool:meta_pixel"
    assert one.evidence["data"][0]["kind"] == "email address, hashed"
    assert "canary" not in json.dumps([f.model_dump(mode="json") for f in found]).lower()
