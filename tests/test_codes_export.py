"""Tests for the dashboard's copy of the code catalogue (web/src/lib/issueCodes.json, made by
core.codes.export): it matches core/codes exactly (run `uv run python -m core.codes.export` when
this fails), lists every code once with a title, one sentence on what it means and fix steps where
we wrote them, a ZAP repeat borrows the steps of the code it repeats, and the OWASP Top 10 labels
and category table are carried along.

Uses: core.codes, core.codes.export. Used by: pytest.
"""

import json

from core.codes import CODES
from core.codes.export import OUT, render


def test_generated_file_is_up_to_date() -> None:
    assert OUT.read_text(encoding="utf-8") == render(), "run: uv run python -m core.codes.export"


def test_every_code_once_with_words() -> None:
    data = json.loads(render())
    codes = [c["code"] for c in data["codes"]]
    assert sorted(codes) == sorted(c.code for c in CODES) and len(codes) == len(set(codes))
    for c in data["codes"]:
        assert c["name"] and c["meaning"].endswith((".", "!", "?")), c["code"]
    by = {c["code"]: c for c in data["codes"]}
    assert by["SF-SEC-104"]["steps"]  # a preset code has its fix steps
    assert by["SF-SEC-623"]["steps"] == by["SF-SEC-106"]["steps"]  # ZAP repeat of nosniff
    assert "facts about the host" in by["SF-SEC-307"]["meaning"]
    groups = [g["code"] for g in data["groups"]]
    assert groups == ["SEC", "EXP", "SPD", "EML", "THR", "CLD", "SRV", "UPT", "DET"]


def test_owasp_labels_and_table() -> None:
    data = json.loads(render())
    table = data["owasp"]
    assert table["edition"] == "2025" and table["title"] == "OWASP Top 10:2025"
    ids = [c["id"] for c in table["categories"]]
    assert ids == [f"A{n:02d}" for n in range(1, 11)]
    assert all(c["name"] and c["url"].startswith("https://") for c in table["categories"])
    by = {c["code"]: c for c in data["codes"]}
    assert by["SF-SEC-601"]["owasp"] == ["A05"] and by["SF-SEC-601"]["cwe"] == [89]
    assert by["SF-SEC-307"]["owasp"] == [] and by["SF-SEC-307"]["owasp_none"]
    assert by["SF-EML-101"]["owasp"] == [] and by["SF-EML-101"]["owasp_none"] == ""
    assert all(set(c["owasp"]) <= set(ids) for c in data["codes"])


def test_examples_false_alarm_and_refs_are_exported() -> None:
    by = {c["code"]: c for c in json.loads(render())["codes"]}
    hsts = by["SF-SEC-101"]
    stacks = {e["lang"] for e in hsts["examples"]}
    assert {"nginx", "Caddy", "Apache", "vercel.json", "Netlify _headers", "Next.js"} <= stacks
    assert all(e["code"] for e in hsts["examples"])
    assert hsts["snippet"] and hsts["snippet"]["lang"] == "nginx"
    assert by["SF-SEC-104"]["false_alarm"]
    assert by["SF-SEC-624"]["examples"] == hsts["examples"]  # a ZAP repeat borrows them too
    for c in by.values():
        for ref in c["refs"]:
            assert ref["label"] and ref["url"].startswith("https://"), c["code"]


def test_security_and_email_codes_all_have_text() -> None:
    """Every Security and Email code that isn't a catch-all or a repeat has our preset text."""
    missing = [
        c.code
        for c in CODES
        if c.group_code in ("SEC", "EML") and not (c.catch_all or c.same_as) and not c.preset
    ]
    # The group-level "Other" codes (SF-SEC-099, SF-EML-099) carry no catch_all flag.
    assert [m for m in missing if not m.endswith("-099")] == []
