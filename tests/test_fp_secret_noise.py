"""Key rules on things that are not keys, and on keys that must still be reported: a lock file's
checksums, a file that is a list of checksums, obvious placeholders in a provider's key format,
and curl or JWT examples in documentation. A real-format provider key keeps its rating wherever
it is. Keys are put together at run time so no key-shaped text sits in this repo.
Uses: worker.jobs.secret_triage, code_secrets, code_upload, secret_head. Used by: `pytest`.
"""

import hashlib
from pathlib import Path

import pytest

from core.findings import Severity
from worker.jobs import code_secrets, code_upload, secret_head
from worker.jobs.secret_triage import by_file, docs_level, is_placeholder, not_a_secret

GENERIC = "generic-api-key"
RANDOM = "Vy2VyYTTsKPv8W5aEOW" + "UbB9Bt3DEKePbHmI4m9Vc"
OPENAI = "sk-proj-" + "Zq8" + "Lm2Vx9TrW4nB7cK1dY6hJ3fG5aE0pU"
STRIPE_LIVE = "sk_" + "live_" + "9aB3cD7eF1gH5iJ2kL8mN4pQ"
AWS = "AKIA" + "Q7ZP2M4X" + "K9WB3TLD"


def _hashes(n: int, size: int = 32) -> list[str]:
    return [hashlib.sha256(str(i).encode()).hexdigest()[:size] for i in range(n)]


def _listing(values: list[str]) -> str:
    return "".join(f"  greeting.line{i}: {v}\n" for i, v in enumerate(values))


@pytest.mark.parametrize(
    "file",
    [
        "i18n.lock",
        "web/yarn.lock",
        "Cargo.lock",
        "api/package-lock.json",
        "pnpm-lock.yaml",
        "go.sum",
    ],
)
def test_a_generic_match_in_a_lock_file_is_a_checksum(file: str) -> None:
    key = _hashes(1)[0]
    assert by_file(GENERIC, file) == "a lock file's checksum"
    assert not_a_secret(GENERIC, file, [key], f"key: {key}") == "a lock file's checksum"


@pytest.mark.parametrize("file", ["i18n.lock", "Gemfile.lock"])
def test_a_providers_key_in_a_lock_file_is_still_reported(file: str) -> None:
    assert by_file("openai-api-key", file) is None
    assert not_a_secret("openai-api-key", file, [OPENAI], f"token: {OPENAI}") is None


@pytest.mark.parametrize("file", ["config/unlock.py", "src/lock.ts", "deploy/locker.yml"])
def test_a_file_that_only_has_lock_in_its_name_is_judged_as_before(file: str) -> None:
    assert by_file(GENERIC, file) is None


@pytest.mark.parametrize("size", [32, 40, 64])
def test_one_line_of_a_list_of_checksums_is_not_a_key(size: int) -> None:
    values = _hashes(12, size)
    text = _listing(values)
    line = f"  greeting.line3: {values[3]}"
    got = not_a_secret(GENERIC, "sync/state.yml", [values[3]], line, text)
    assert got == "one of a list of checksums"
    assert not_a_secret(GENERIC, "sync/state.yml", [values[3].upper()], line, text.upper())


@pytest.mark.parametrize(
    ("key", "text", "why"),
    [
        # A config file with one or two hex values: either could be a key.
        (_hashes(1)[0], f"api_key: {_hashes(1)[0]}\nsalt: {_hashes(2)[1]}\n", "a lone hex value"),
        # Nine different values are not yet a list.
        (_hashes(9)[0], _listing(_hashes(9)), "under the count"),
        # The same value on every line is one value.
        (_hashes(1)[0], _listing(_hashes(1) * 30), "one value repeated"),
        # A 32-character key in a file whose many hashes are another length.
        (_hashes(1, 32)[0], _listing(_hashes(20, 40)) + f"key: {_hashes(1, 32)[0]}\n", "length"),
        # A value that is not hex, in a list of checksums.
        (RANDOM, _listing(_hashes(20)) + f"api_key: {RANDOM}\n", "not hex"),
        # No file text to judge from.
        (_hashes(1)[0], "", "no text"),
    ],
)
def test_a_hex_value_outside_a_list_of_checksums_is_still_reported(
    key: str, text: str, why: str
) -> None:
    assert not_a_secret(GENERIC, "config/app.yml", [key], f"api_key: {key}", text) is None, why


def test_a_providers_key_among_checksums_is_still_reported() -> None:
    text = _listing(_hashes(20)) + f"token: {OPENAI}\n"
    assert not_a_secret("openai-api-key", "sync/state.yml", [OPENAI], OPENAI, text) is None


@pytest.mark.parametrize(
    "key",
    [
        "sk_" + "test_" + "randomString",
        "sk_" + "test_" + "1234567890",
        "whsec_" + "1234567890",
        "app_live_" + "abc123",
        "Bearer your_secret_key",
        "api-your-key-here",
        "your_client_id",
        "app_live_" + "x" * 32,
    ],
)
def test_an_obvious_placeholder_in_a_providers_format_is_not_a_key(key: str) -> None:
    assert is_placeholder(key)
    assert not_a_secret("stripe-access-token", "src/pay.ts", [key], f'k = "{key}"') == "placeholder"


@pytest.mark.parametrize(
    ("rule", "key", "file"),
    [
        ("openai-api-key", OPENAI, "config/settings.py"),
        ("stripe-access-token", STRIPE_LIVE, ".env"),
        ("aws-access-token", AWS, "deploy/terraform.tfvars"),
        ("stripe-access-token", STRIPE_LIVE, "docs/setup.md"),
        ("generic-api-key", RANDOM, "config/settings.py"),
        # Letters that only look like a placeholder word inside a random key.
        ("generic-api-key", "kQ9myR4theZ7yourW2" + "pL8xxT5", "config/settings.py"),
    ],
)
def test_a_real_format_key_is_still_reported(rule: str, key: str, file: str) -> None:
    assert not is_placeholder(key)
    assert not_a_secret(rule, file, [key], f'value = "{key}"') is None


def _leak(rule: str, file: str) -> dict[str, object]:
    return {"RuleID": rule, "File": file, "Commit": "a" * 40, "StartLine": 3}


@pytest.mark.parametrize(
    ("rule", "file", "level", "noted"),
    [
        # A shape any token has, in documentation: an example, most likely.
        ("curl-auth-header", "docs/api.md", Severity.info, True),
        ("curl-auth-user", "README.md", Severity.info, True),
        ("jwt", "README.md", Severity.medium, True),
        ("generic-api-key", "docs/api.rst", Severity.info, True),
        # The same rules in a file that runs: as before.
        ("curl-auth-header", "scripts/deploy.sh", Severity.critical, False),
        ("jwt", "src/client.ts", Severity.critical, False),
        ("generic-api-key", "src/client.ts", Severity.medium, False),
        # A provider's key format keeps its rating in documentation too.
        ("openai-api-key", "README.md", Severity.critical, False),
        ("stripe-access-token", "docs/pay.md", Severity.critical, False),
        ("private-key", "docs/deploy.md", Severity.critical, False),
    ],
)
def test_rating_by_rule_and_documentation(
    rule: str, file: str, level: Severity, noted: bool
) -> None:
    assert (docs_level(rule) is not None) == (noted or not file.endswith((".md", ".rst")))
    (f,) = code_secrets.gitleaks_findings([_leak(rule, file)], "me/shop", [True])
    assert f.severity == level
    assert ("documentation file" in (f.summary or "")) == noted


def test_one_key_in_documentation_and_in_code_is_rated_by_the_code() -> None:
    leaks = [_leak("jwt", "README.md"), _leak("jwt", "src/client.ts")]
    (f,) = code_secrets.gitleaks_findings(leaks, "me/shop", [True, True], None, ["k1", "k1"])
    assert f.severity == Severity.critical


def test_an_uploaded_zip_gets_the_same_triage(tmp_path: Path) -> None:
    values = _hashes(12)
    files = {
        "i18n.lock": f'api_key = "{values[0]}"\n',
        "docs/api.md": f'curl -H "Authorization: Bearer {RANDOM}" https://api.test/v1\n',
        "deploy/run.sh": f'curl -H "Authorization: Bearer {RANDOM}" https://api.test/v1\n',
        "README.md": f'api_key = "{OPENAI}"\n',
        "config/app.py": f'api_key = "{values[1]}"\n',
    }
    rules = {
        "docs/api.md": "curl-auth-header",
        "deploy/run.sh": "curl-auth-header",
        "README.md": "openai-api-key",
    }
    report = []
    for rel, text in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
        rule = rules.get(rel, GENERIC)
        report.append({"RuleID": rule, "File": str(tmp_path / rel), "StartLine": 1, "EndLine": 1})
    left_out: dict[str, int] = {}
    found = code_upload.secret_findings(report, "upload", tmp_path, left_out)
    assert left_out == {"a lock file's checksum": 1}
    assert {f.evidence["file"]: f.severity for f in found} == {
        "docs/api.md": Severity.info,
        "deploy/run.sh": Severity.critical,
        "README.md": Severity.critical,
        "config/app.py": Severity.medium,
    }


def test_lock_file_matches_past_the_read_cap_are_still_left_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(secret_head, "MAX_CHECKED", 1)
    (tmp_path / "i18n.lock").write_text(_listing(_hashes(4)), encoding="utf-8")
    report = [
        {"RuleID": GENERIC, "File": str(tmp_path / "i18n.lock"), "StartLine": n, "EndLine": n}
        for n in (1, 2, 3)
    ]
    left_out: dict[str, int] = {}
    assert code_upload.secret_findings(report, "upload", tmp_path, left_out) == []
    assert left_out == {"a lock file's checksum": 3}
    reads = secret_head.read_all(tmp_path, [{**leak, "File": "i18n.lock"} for leak in report])
    assert [r.not_secret for r in reads] == ["a lock file's checksum"] * 3


# A testing account's password with no digit, as a login form and the seed data both hold it
# (score round 4: Juice Shop's login component stopped being reported once its match was read).
PHRASE = "IamUsed" + "ForTesting"


@pytest.mark.parametrize(
    ("key", "window"),
    [
        (PHRASE, f"  public testingPassword = '{PHRASE}'"),
        ("uss enter" + "prise", "  password: 'uss enter" + "prise'"),
        ("focusOn" + "Science!", 'password = "focusOn' + 'Science!"'),
    ],
)
def test_a_quoted_passphrase_is_a_password_not_a_name(key: str, window: str) -> None:
    assert not_a_secret("generic-password", "src/app/login.component.ts", [key], window) is None


@pytest.mark.parametrize(
    ("rule", "key", "window"),
    [
        ("generic-password", "passwordInput", "password = 'passwordInput'"),
        ("generic-password", "current-password", "password: 'current-password'"),
        ("generic-password", "PasswordField", "password = PasswordField(x)"),
        ("generic-password", "ResetToken", "password = ResetToken"),
        ("generic-api-key", PHRASE, f"apiKey = '{PHRASE}'"),
    ],
)
def test_names_stay_names(rule: str, key: str, window: str) -> None:
    assert not_a_secret(rule, "src/a.ts", [key], window) == "a name, not a key"


def test_an_upload_reads_its_matches_in_a_fixed_order_past_the_old_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Betterleaks lists matches in no fixed order. They are read by file and line, lock and
    translation files don't use up reads, and the same password in the seed data and a login
    form is one finding with both places whatever order the report came in."""
    monkeypatch.setattr(secret_head, "MAX_CHECKED", 1)  # the git-history cap does not apply
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "users.yml").write_text(f"  password: '{PHRASE}'\n", encoding="utf-8")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "login.ts").write_text(
        f"  public testingPassword = '{PHRASE}'\n", encoding="utf-8"
    )
    (tmp_path / "yarn.lock").write_text(_listing(_hashes(3)), encoding="utf-8")

    def leak(file: str, match: str) -> dict:
        path = str(tmp_path / file)
        return {"RuleID": "generic-password", "File": path, "StartLine": 1, "Match": match}

    report = [
        leak("yarn.lock", "x"),
        leak("app/login.ts", "testingPassword = 'REDACTED'"),
        leak("data/users.yml", "password: 'REDACTED'"),
    ]
    first = code_upload.secret_findings(report, "upload", tmp_path)
    again = code_upload.secret_findings(list(reversed(report)), "upload", tmp_path)
    assert [f.location for f in first] == [f.location for f in again]
    (f,) = first
    assert f.location.startswith("upload#key:")
    assert [p["file"] for p in f.evidence["places"]] == ["app/login.ts", "data/users.yml"]
    assert PHRASE not in f.model_dump_json()


def test_a_clone_reads_lock_files_without_using_up_the_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(secret_head, "MAX_CHECKED", 1)
    report = [
        {"RuleID": GENERIC, "File": "src/app.py", "StartLine": 1},
        {"RuleID": GENERIC, "File": "a.lock", "StartLine": 1},
        {"RuleID": GENERIC, "File": "b.lock", "StartLine": 1},
    ]
    called: list[str] = []
    monkeypatch.setattr(secret_head, "read", lambda _r, leak: called.append(leak["File"]))
    secret_head.read_all(tmp_path, secret_head.in_order(report))
    assert called == ["src/app.py"]
