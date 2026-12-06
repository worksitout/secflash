"""Tests for the masking that text goes through before it leaves for an issue tracker or a digest:
secret lines hidden, tokens, emails, query values and long opaque strings replaced, ordinary
evidence kept, and the cap held.
Uses: app.services.text_mask. Used by: pytest.
"""

from app.services.text_mask import mask

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlMTIz"


def test_masking_rules() -> None:
    text = "\n".join(
        [
            "set-cookie: sid=abc123456789",
            "token: x",
            f"evidence: Bearer {JWT}",
            "mail me at jane.doe@example.com",
            "GET https://a.example/p?key=SECRETQUERYVALUE&x=1",
            "hash 0123456789abcdef0123456789abcdef0123",
            "api_key=sk_live_0123456789",
            "script-src 'self' https://cdn.example",
        ]
    )
    out = mask(text, 2000)
    for bad in [
        "abc123456789",
        JWT,
        "jane.doe",
        "SECRETQUERYVALUE",
        "0123456789abcdef0123",
        "sk_live",
    ]:
        assert bad not in out, bad
    assert "set-cookie: [hidden]" in out and "token: [hidden]" in out
    assert "?key=…&x=…" in out
    assert "script-src 'self' https://cdn.example" in out  # ordinary evidence stays
    assert len(mask("a" * 50 + " b" * 400, 100)) <= 100
