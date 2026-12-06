"""The generic key pattern on things that are not secrets: a migration's name, a value its line
labels a fingerprint, hash, checksum or id, a commented-out line of an example file; and a generic
match in a documentation file is info. A rule for one provider's key format is never judged by
where the key is. Keys are put together at run time so no key-shaped text sits in this repo.

Uses: worker.jobs.secret_triage, worker.jobs.code_secrets, worker.jobs.code_upload.
Used by: `pytest`.
"""

from pathlib import Path

import pytest

from core.findings import Severity
from worker.jobs import code_secrets, code_upload
from worker.jobs.secret_triage import in_docs, not_a_secret

GENERIC = "generic-api-key"
RANDOM = "Vy2VyYTTsKPv8W5aEOW" + "UbB9Bt3DEKePbHmI4m9Vc"
HEX40 = "13bb3a34c9e380258ce4" + "3d595ca0f3e61b4a7c20"
OPENAI = "sk-proj-" + "Zq8" + "Lm2Vx9TrW4nB7cK1dY6hJ3fG5aE0pU"


def _why(file: str, key: str, line: str, rule: str = GENERIC) -> str | None:
    return not_a_secret(rule, file, [key], line)


def test_a_migrations_name_is_not_a_key() -> None:
    name = "0018_remove_ping_body"
    line = f'    dependencies = [("api", "{name}")]'
    assert _why("hc/api/migrations/0019_check_tags.py", name, line) == "a migration's name"
    # The same words outside a migrations folder, and a random value inside one, are reported.
    assert _why("hc/api/views.py", name, line) is None
    assert _why("hc/api/migrations/0019_check_tags.py", RANDOM, f'API_KEY = "{RANDOM}"') is None


@pytest.mark.parametrize(
    ("file", "line"),
    [
        ("SECURITY.md", "you can use the following GPG key: `{key}`"),
        ("src/api/web.rs", '    "android:apk-key-hash:{key}" ]'),
        ("templates/docs/api.md", '      "unique_key": "{key}",'),
        ("release/notes.txt", "sha256: {key}"),
        ("src/config.ts", "const KEY_FINGERPRINT = '{key}'"),
        ("src/keys.py", 'signing_key_id = "{key}"'),
    ],
)
def test_a_value_the_line_calls_a_fingerprint_hash_or_id_is_not_a_key(file: str, line: str) -> None:
    assert _why(file, HEX40, line.format(key=HEX40)) == "a fingerprint, hash or id"


@pytest.mark.parametrize(
    "line",
    [
        "API_KEY={key}",
        "GPG_KEY_PASSWORD={key}",  # the word GPG is there, the label is a password
        'const hashSecret = "{key}"',
        "fingerprint_api_token: {key}",
        '"api_key": "{key}",',
    ],
)
def test_a_value_with_a_secrets_label_is_still_reported(line: str) -> None:
    """The dangerous twin: the label has to sit right before the value and name a non-secret."""
    assert _why("src/config.py", RANDOM, line.format(key=RANDOM)) is None


def test_a_commented_out_line_of_an_example_file_is_not_a_key() -> None:
    line = f"# ADMIN_TOKEN={RANDOM}"
    for file in (".env.template", ".env.example", "deploy/config.sample.yml"):
        assert _why(file, RANDOM, line) == "a commented-out example"
    # Not commented out, or commented out in a file that isn't an example: reported.
    assert _why(".env.template", RANDOM, f"ADMIN_TOKEN={RANDOM}") is None
    assert _why(".env", RANDOM, line) is None
    assert _why("src/settings.py", RANDOM, line) is None


def test_a_provider_key_is_reported_wherever_it_is() -> None:
    """The dangerous twin: none of the generic rule's reasons applies to a known key format."""
    for file, line in [
        ("hc/api/migrations/0019_check_tags.py", f'KEY = "{OPENAI}"'),
        (".env.template", f"# OPENAI_API_KEY={OPENAI}"),
        ("SECURITY.md", f"fingerprint: {OPENAI}"),
        ("docs/api.md", f'"unique_key": "{OPENAI}"'),
    ]:
        assert _why(file, OPENAI, line, "openai-api-key") is None
        assert _why(file, OPENAI, line, "aws-access-token") is None


def _leak(rule: str, file: str) -> dict:
    return {"RuleID": rule, "File": file, "Commit": "a" * 40, "StartLine": 3}


def test_a_generic_match_in_a_documentation_file_is_info_and_says_why() -> None:
    assert in_docs("docs/api.md") and in_docs("README.rst") and not in_docs("src/docs.py")
    (doc,) = code_secrets.gitleaks_findings([_leak(GENERIC, "docs/api.md")], "me/shop", [True])
    assert doc.severity == Severity.info and "documentation file" in (doc.summary or "")
    (code,) = code_secrets.gitleaks_findings([_leak(GENERIC, "src/api.py")], "me/shop", [True])
    assert code.severity == Severity.medium
    # One key in a doc and in code: the code decides.
    leaks = [_leak(GENERIC, "docs/api.md"), _leak(GENERIC, "src/api.py")]
    (both,) = code_secrets.gitleaks_findings(leaks, "me/shop", [True, True], None, ["k1", "k1"])
    assert both.severity == Severity.medium
    # A provider key in a documentation file is as critical as anywhere.
    (real,) = code_secrets.gitleaks_findings(
        [_leak("openai-api-key", "README.md")], "me/shop", [True]
    )
    assert real.severity == Severity.critical and "documentation" not in (real.summary or "")


def test_a_file_in_a_docs_folder_counts_as_documentation() -> None:
    """A wiki article kept as a .js file in docs/ (its sample curl header) is rated like a .md
    there: the confidence reason already called it documentation, the rating didn't follow."""
    art = "docs/site/wiki/articles/database-dumping.js"
    assert in_docs(art) and in_docs("docs\\guide\\setup.js") and not in_docs("src/docsearch.js")
    (curl,) = code_secrets.gitleaks_findings([_leak("curl-auth-header", art)], "me/site", [True])
    assert curl.severity == Severity.info and "documentation" in (curl.summary or "")
    # The same header in the app's own code stays critical.
    (app,) = code_secrets.gitleaks_findings([_leak("curl-auth-header", "src/x.js")], "me/s", [True])
    assert app.severity == Severity.critical


def test_an_uploaded_zip_gets_the_same_triage(tmp_path: Path) -> None:
    files = {
        "hc/api/migrations/0019_tags.py": 'dependencies = [("api", "0018_remove_ping_body")]\n',
        "SECURITY.md": f"GPG key: `{HEX40}`\n",
        ".env.template": f"# ADMIN_TOKEN={RANDOM}\n",
        "docs/setup.md": f'api_key = "{RANDOM[::-1]}"\n',  # another key: its own finding
        "src/settings.py": f'api_key = "{RANDOM}"\n',
        "playwright/setup.ts": f'const apiKey = "{OPENAI}"\n',
    }
    report = []
    for rel, text in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
        rule = "openai-api-key" if OPENAI in text else GENERIC
        report.append({"RuleID": rule, "File": str(tmp_path / rel), "StartLine": 1, "EndLine": 1})
    left_out: dict[str, int] = {}
    found = code_upload.secret_findings(report, "upload", tmp_path, left_out)
    assert left_out == {
        "a migration's name": 1,
        "a fingerprint, hash or id": 1,
        "a commented-out example": 1,
    }
    by = {f.evidence["file"]: f.severity for f in found}
    assert by == {
        "docs/setup.md": Severity.info,
        "src/settings.py": Severity.medium,
        "playwright/setup.ts": Severity.critical,
    }
