"""Secrets in the code scan: placeholders, public keys, extension keys and names are not secrets;
the generic rule never goes above medium; a provider key only in history is still critical.

Uses: worker.jobs.secret_triage, code_scan.gitleaks_findings. Used by: `pytest`.
"""

import pytest

from worker.jobs import code_scan
from worker.jobs.secret_triage import not_a_secret

REAL = "sk-proj-" + "Zq8" + "Lm2Vx9TrW4nB7cK1dY6hJ3fG5aE0pU"


@pytest.mark.parametrize(
    "key",
    [
        "YOUR_API_KEY_HERE",
        "xxxxxxxxxxxxxxxxxxxx",
        "<your-key>",
        "00000000000000000000",
        "1234567890123456",
        "abcdefghijklmnop",
        "xoxb-T00000000-B00000000-XXXXXXXXXXXXXXXXXXXX",
        "sk_test_example_key_value",
    ],
)
def test_placeholders_are_not_secrets(key: str) -> None:
    assert not_a_secret("generic-api-key", "src/a.ts", [key], f"k = '{key}'") == "placeholder"


def test_public_keys_and_extension_keys_and_names() -> None:
    phc = "phc_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
    assert not_a_secret("generic-api-key", "a.js", [phc], phc) == "public by design"
    assert not_a_secret("generic-api-key", "a.js", ["pk_live_" + "A1b2C3d4E5f6"], "x")
    ext = '{"key": "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA1"}'
    assert (
        not_a_secret("generic-api-key", "ext/manifest.json", ["MIIBIjAN" + "1"], ext)
        == "browser extension key"
    )
    name = "getUserProfileCacheKey"
    got = not_a_secret("generic-api-key", "a.ts", [name], f"const apiKey = {name}(id)")
    assert got == "a name, not a key"
    # A real key, and a named one under a provider rule, are not skipped.
    assert not_a_secret("generic-api-key", "a.ts", [REAL], f"apiKey = '{REAL}'") is None
    assert not_a_secret("openai-api-key", "a.ts", [name], name) is None


def test_generic_is_capped_and_provider_keys_stay_critical() -> None:
    def leak(rule: str) -> dict:
        return {"RuleID": rule, "File": "a.js", "Commit": "a" * 40, "StartLine": 1}

    (g,) = code_scan.gitleaks_findings([leak("generic-api-key")], "me/shop", [True])
    assert g.severity == "medium" and "generic pattern" in (g.summary or "")
    (g2,) = code_scan.gitleaks_findings([leak("generic-api-key")], "me/shop", [None])
    assert g2.severity == "medium"
    (p,) = code_scan.gitleaks_findings([leak("openai-api-key")], "me/shop", [False])
    assert p.severity == "critical" and "revoked" in (p.summary or "")
    # A skipped leak gets no finding.
    out = code_scan.gitleaks_findings([leak("openai-api-key")], "me/shop", [True], ["placeholder"])
    assert out == []
