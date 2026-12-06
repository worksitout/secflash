"""Tests for a report row's evidence text and address: fix_prompt never shows as evidence, long
values are kept whole (or cut at a word with a note past 2000 characters), never cut mid-sentence
at 400, and the shown address drops the internal "#zap-<rule>" / "#load" suffix.

Uses: app.services.report_rows, app.models. Used by: pytest.
"""

from app.models import Finding
from app.services.report_rows import evidence_text, shown_location


def _f(evidence: dict[str, object]) -> Finding:
    return Finding(
        source="re_static", check_id="re.bundle_readable", evidence=evidence, location="x"
    )


def test_fix_prompt_is_not_evidence() -> None:
    text = evidence_text(_f({"bytes": 1782, "fix_prompt": "Fix it like this."}))
    assert "bytes: 1782" in text and "fix_prompt" not in text and "Fix it" not in text


def test_long_values_are_not_cut_mid_sentence() -> None:
    long = "word " * 150  # 750 characters
    assert evidence_text(_f({"header": long.strip()})).endswith("word")
    huge = "word " * 1000
    out = evidence_text(_f({"header": huge}))
    assert out.endswith("(5000 characters)") and "wo …" not in out


def test_where_drops_the_internal_key_suffix() -> None:
    assert shown_location("https://a.test/x#zap-10098") == "https://a.test/x"
    assert shown_location("https://a.test/#load") == "https://a.test/"
    assert shown_location("https://a.test/#section") == "https://a.test/#section"
