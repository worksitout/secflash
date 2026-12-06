"""The generic key pattern on values that are not keys because of where they sit: text in a
translation file, the next line's name after an empty value, a name that says identifier, an
example in API documentation; a CI file's env value and a provider's key in an API example stay
reported but are weak; a curl header's token that is only words is a stand-in. Each with its
dangerous twin, which is still reported as before. Keys are put together at run time so no
key-shaped text sits in this repo.
Uses: worker.jobs (secret_triage, secret_context, secret_head, code_upload, code_secrets),
core.confidence. Used by: `pytest`.
"""

from pathlib import Path

import pytest

from core.confidence import PLAUSIBLE, STRONG, WEAK, assess
from core.findings import FindingIn, Severity
from worker.jobs import code_secrets, code_upload, secret_context, secret_head
from worker.jobs.secret_triage import (
    API_EXAMPLE,
    LOCALE_FILE,
    NEXT_NAME,
    by_file,
    not_a_secret,
    value_note,
)

GENERIC = "generic-api-key"
RANDOM = "Hq7TzW2mXc9LpR4vNb" + "8KdY3sFg6JeA1uQo5ViZ"
OTHER = "Pz4KmT8wQe2LxV6nRb" + "9HcY1sDg7JfA3uXo5NiW"
STRIPE = "sk_" + "live_" + "9aB3cD7eF1gH5iJ2kL8mN4pQ"
PROVIDER = "stripe-access-token"


def _why(file: str, key: str, line: str, rule: str = GENERIC) -> str | None:
    return not_a_secret(rule, file, [key], line)


def _read(tmp_path: Path, rel: str, text: str, line: int, rule: str = GENERIC) -> secret_head.Read:
    """The triage of one match, with the key read from the file by the rule's own pattern."""
    (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / rel).write_text(text, encoding="utf-8")
    leak = {"RuleID": rule, "File": rel, "StartLine": line, "EndLine": line}
    return secret_head.read_in_files(tmp_path, leak)


def _confidence(f: FindingIn) -> tuple[int, str]:
    got = assess(f.check_id, str(f.severity), f.evidence)
    return got.level, got.reason


# --- translation files ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "file",
    [
        "packages/i18n/locales/en/common.json",
        "config/locales/fr.yml",
        "web/lang/de.json",
        "app/translations/messages.po",
    ],
)
def test_a_generic_match_in_a_translation_file_is_text(file: str) -> None:
    assert by_file(GENERIC, file) == LOCALE_FILE
    line = '"turn_off_auth": "Turn off sign-in", "turn_off_2fa_hint": "x"'
    assert _why(file, "turn_off_2fa_hint", line) == LOCALE_FILE
    # A provider's key format is reported there too.
    assert by_file(PROVIDER, file) is None
    assert _why(file, STRIPE, f'"hint": "{STRIPE}"', PROVIDER) is None


@pytest.mark.parametrize("file", ["src/lang.json", "locales/build.py", "config/settings.json"])
def test_a_file_that_is_not_a_translation_file_is_judged_as_before(file: str) -> None:
    assert by_file(GENERIC, file) is None
    assert _why(file, RANDOM, f'"api_key": "{RANDOM}"') is None


# --- an empty value ------------------------------------------------------------------------------


def test_the_next_lines_name_after_an_empty_value_is_not_a_key(tmp_path: Path) -> None:
    text = "QA_PASSWORD=\nQA_LOGIN_CREDENTIALS=\nE2E_SHEET_KEYS_V2=\nOTHER=1\n"
    got = _read(tmp_path, ".env", text, 2)
    assert got.not_secret == NEXT_NAME
    # The same when the match is reported with both of its lines.
    both = {"RuleID": GENERIC, "File": ".env", "StartLine": 2, "EndLine": 3}
    assert secret_head.read_in_files(tmp_path, both).not_secret == NEXT_NAME
    # The same in JSON: the value ends the line, the next line's name follows.
    text = '{\n  "reset_help": "Reset your token",\n  "reset_2fa_recommendation": "Do it soon"\n}\n'
    assert _read(tmp_path, "src/strings.json", text, 2).not_secret == NEXT_NAME


def test_a_value_on_the_line_or_on_the_next_line_is_still_reported(tmp_path: Path) -> None:
    assert _read(tmp_path, ".env", f"QA_LOGIN_CREDENTIALS={RANDOM}\nNEXT=1\n", 1).not_secret is None
    # A value that sits alone on the next line is a value, not a name.
    got = _read(tmp_path, "deploy/values.yml", f"secret_key:\n  {RANDOM}\nport: 80\n", 1)
    assert got.not_secret is None
    assert got.key_id is not None
    # The next line's name has a key-like value of its own, which the match over the line
    # break hides: the finding stays.
    text = f'{{\n  "sign_in_help": "Use your token",\n  "client_secret_v2": "{RANDOM}"\n}}\n'
    assert _read(tmp_path, "src/settings.json", text, 2).not_secret is None
    assert _read(tmp_path, ".env", f"QA_TOKEN=\nCLIENT_SECRET_V2: {RANDOM}\n", 1).not_secret is None


# --- identifiers ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "VITE_EMBED_OAUTH_CLIENT_ID={key}",
        'const oauthClientId = "{key}"',
        "AUTH_APP_ID={key}",
        "TOKEN_PROJECT_ID: {key}",
        "AUTH_TENANT_ID={key}",
        "NEXT_PUBLIC_AUTH_PUBLISHABLE_KEY={key}",
        "AUTH_PUBLISHABLE={key}",
        "CAPTCHA_AUTH_SITE_KEY={key}",
        "AUTH_PUBLIC_KEY={key}",
    ],
)
def test_a_name_that_says_identifier_is_not_a_key(line: str) -> None:
    assert _why("src/config.ts", RANDOM, line.format(key=RANDOM)) == "a fingerprint, hash or id"


@pytest.mark.parametrize(
    "line",
    [
        "OAUTH_CLIENT_SECRET={key}",
        "SECRET_KEY={key}",
        "API_KEY={key}",
        "PRIVATE_KEY={key}",
        "CLIENT_ID_SECRET={key}",
        'const appIdToken = "{key}"',
    ],
)
def test_a_secrets_name_is_still_reported(line: str) -> None:
    assert _why("src/config.ts", RANDOM, line.format(key=RANDOM)) is None


def test_a_providers_key_under_an_identifier_name_is_still_reported() -> None:
    assert _why("src/config.ts", STRIPE, f"AUTH_CLIENT_ID={STRIPE}", PROVIDER) is None


# --- API documentation examples ------------------------------------------------------------------

OPENAPI = """{{
  "openapi": "3.0.0",
  "paths": {{}},
  "components": {{
    "schemas": {{
      "Created": {{
        "properties": {{
          "data": {{
            "example": {{
              "clientId": "abc",
              "clientSecret": "{key}"
            }},
            "allOf": []
          }}
        }}
      }}
    }}
  }}
}}
"""
DTO = """export class Created {{
  @ApiProperty({{ example: "ok" }})
  status!: string;

  @ApiProperty({{
    example: {{
      clientId: "abc",
      clientSecret: "{key}",
    }},
  }})
  data!: Output;
}}
"""
PLAIN_TS = """export const settings = {{
  example: {{
    clientId: "abc",
    clientSecret: "{key}",
  }},
}};
"""


def test_an_api_documentation_example_is_not_a_key(tmp_path: Path) -> None:
    got = _read(tmp_path, "docs/api/openapi.json", OPENAPI.format(key=RANDOM), 11)
    assert got.not_secret == API_EXAMPLE
    assert (
        _read(tmp_path, "src/created.dto.ts", DTO.format(key=RANDOM), 8).not_secret == API_EXAMPLE
    )
    yaml = f"openapi: 3.1.0\ncomponents:\n  x:\n    example:\n      clientSecret: {RANDOM}\n"
    assert _read(tmp_path, "api/spec.yaml", yaml, 5).not_secret == API_EXAMPLE
    line = f'  @ApiProperty({{ example: "{RANDOM}" }})\n  clientSecret!: string;\n'
    assert secret_context.api_example("src/a.dto.ts", line, 1, RANDOM)


def test_the_same_value_outside_an_api_example_is_still_reported(tmp_path: Path) -> None:
    # The same JSON in a file that is no API description.
    plain = OPENAPI.format(key=RANDOM).replace('"openapi": "3.0.0",', '"name": "settings",')
    assert _read(tmp_path, "config/data.json", plain, 11).not_secret is None
    # An API description, but the value is not under an example.
    outside = OPENAPI.format(key=RANDOM).replace('"example": {', '"default": {')
    assert _read(tmp_path, "docs/api/openapi.json", outside, 11).not_secret is None
    # An `example` object in code that is no API decorator.
    assert _read(tmp_path, "src/settings.ts", PLAIN_TS.format(key=RANDOM), 4).not_secret is None
    # A decorator's field after the example has closed.
    after = DTO.format(key="x") + f'export const cfg = {{ clientSecret: "{RANDOM}" }};\n'
    assert _read(tmp_path, "src/created.dto.ts", after, 13).not_secret is None


def test_a_providers_key_in_an_api_example_stays_but_is_weak(tmp_path: Path) -> None:
    rule = PROVIDER
    path = tmp_path / "docs" / "openapi.json"
    path.parent.mkdir(parents=True)
    path.write_text(OPENAPI.format(key=STRIPE), encoding="utf-8")
    code = tmp_path / "src" / "client.ts"
    code.parent.mkdir(parents=True)
    code.write_text(f'const apiKey = "{OTHER}";\nconst k = "{STRIPE}";\n', encoding="utf-8")
    leak = {"RuleID": rule, "File": str(path), "StartLine": 11, "EndLine": 11}
    left_out: dict[str, int] = {}
    (f,) = code_upload.secret_findings([leak], "upload", tmp_path, left_out)
    assert left_out == {}
    assert f.severity == Severity.critical
    assert f.evidence["value_note"] == "api_example"
    assert _confidence(f) == (WEAK, "It is an example value in API documentation.")
    # The same key also in code: the finding is rated by the code.
    both = [leak, {"RuleID": rule, "File": str(code), "StartLine": 2, "EndLine": 2}]
    (f,) = code_upload.secret_findings(both, "upload", tmp_path, {})
    assert "value_note" not in f.evidence
    assert _confidence(f)[0] == STRONG


# --- CI files ------------------------------------------------------------------------------------

WORKFLOW = """name: check
on: push
jobs:
  health:
    runs-on: ubuntu-latest
    steps:
      - name: Start the image
        run: ./start.sh
        env:
          SESSION_SECRET: "{key}"
      - name: Deploy
        uses: acme/deploy@v1
        with:
          api_token: "{other}"
"""


def _workflow(tmp_path: Path, rel: str, rule: str = GENERIC, key: str = RANDOM) -> list[FindingIn]:
    path = tmp_path / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(WORKFLOW.format(key=key, other=OTHER), encoding="utf-8")
    report = [
        {"RuleID": rule, "File": str(path), "StartLine": 10, "EndLine": 10},
        {"RuleID": GENERIC, "File": str(path), "StartLine": 14, "EndLine": 14},
    ]
    return code_upload.secret_findings(report, "upload", tmp_path, {})


@pytest.mark.parametrize(
    "rel", [".github/workflows/check.yml", ".github/actions/build-and-test/action.yml"]
)
def test_a_generic_value_in_a_ci_files_env_stays_but_is_weak(tmp_path: Path, rel: str) -> None:
    in_env, in_with = _workflow(tmp_path, rel)
    assert in_env.severity == Severity.medium
    assert in_env.evidence["value_note"] == "ci_test"
    assert "note" not in in_env.evidence
    assert _confidence(in_env) == (WEAK, "It is a value written into a CI file for a test run.")
    # The same file, a value handed to an action: as before.
    assert "value_note" not in in_with.evidence
    assert _confidence(in_with)[0] == PLAUSIBLE


def test_a_providers_key_in_a_ci_files_env_is_reported_as_before(tmp_path: Path) -> None:
    in_env, _ = _workflow(tmp_path, ".github/workflows/check.yml", PROVIDER, STRIPE)
    assert in_env.severity == Severity.critical
    assert "value_note" not in in_env.evidence
    assert _confidence(in_env)[0] == STRONG


def test_an_env_block_outside_ci_is_reported_as_before(tmp_path: Path) -> None:
    in_env, _ = _workflow(tmp_path, "deploy/app.yml")
    assert "value_note" not in in_env.evidence
    assert _confidence(in_env)[0] == PLAUSIBLE
    text = WORKFLOW.format(key=RANDOM, other=OTHER)
    assert value_note(GENERIC, "deploy/app.yml", [RANDOM], text, 10) is None
    assert value_note(GENERIC, ".gitlab-ci.yml", [RANDOM], text, 10) == "ci_test"


def test_a_clones_finding_carries_the_note_only_when_every_place_has_it() -> None:
    def leak(file: str) -> dict[str, object]:
        return {"RuleID": GENERIC, "File": file, "Commit": "a" * 40, "StartLine": 3}

    ci, app = leak(".github/workflows/check.yml"), leak("src/app.py")
    (f,) = code_secrets.gitleaks_findings([ci], "me/shop", [True], None, ["k1"], notes=["ci_test"])
    assert f.evidence["value_note"] == "ci_test"
    assert "note" not in f.evidence
    (f,) = code_secrets.gitleaks_findings(
        [ci, app], "me/shop", [True, True], None, ["k1", "k1"], notes=["ci_test", None]
    )
    assert "value_note" not in f.evidence


# --- curl examples -------------------------------------------------------------------------------


def test_a_curl_token_that_is_only_words_is_a_placeholder() -> None:
    rule = "curl-auth-header"
    for words in ("managed_user_access_token", "ACCESS-TOKEN-HERE"):
        line = f'curl -H "Authorization: Bearer {words}" https://api.test/v1'
        assert _why("scripts/call.sh", words, line, rule) == "placeholder"
    # A token with digits or mixed case, and the same words under another rule: reported.
    line = f'curl -H "Authorization: Bearer {RANDOM}" https://api.test/v1'
    assert _why("scripts/call.sh", RANDOM, line, rule) is None
    assert _why("src/a.py", "managed_user_access_token", "x", PROVIDER) is None
