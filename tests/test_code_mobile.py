"""Tests for the code scan's mobile checks (worker.jobs.code_mobile): the sample repos (each
framework has a `leaky` repo that must flag and a `careful` one of realistic correct code that must
flag nothing; `web_only` is a web repo that must produce nothing), the codes, categories, wording
and evidence of what is found, and recognising an Expo, React Native, Flutter, Capacitor, Ionic or
native project, also in a monorepo subfolder. The rules one by one are in test_code_mobile_rules.py.

Uses: worker.jobs.code_mobile, core.codes, tests.code_mobile_helpers. Used by: pytest.
"""

import json
from pathlib import Path

import pytest

from core.codes import resolve
from core.findings import Category, Severity
from tests.code_mobile_helpers import FIXTURES, REPO, SHA, kinds, pkg, scan, write_repo

# --- the sample repos ---------------------------------------------------------------------


def test_the_leaky_expo_app_flags_every_kind() -> None:
    res = scan(FIXTURES / "expo_leaky")
    assert kinds(res) == {
        ("shipped_secret", ".env"),
        ("shipped_secret", "app.json"),
        ("service_key_client", ".env"),
        ("service_key_client", "src/lib/admin.ts"),
        ("config_keys", "app.json"),
        ("config_keys", "google-services.json"),
        ("plain_storage", "src/lib/session.ts"),
        ("plain_storage", "src/lib/supabase.ts"),
        ("cleartext", "app.json"),
        ("cleartext", "src/api.ts"),
        ("debug_release", "src/api.ts"),
        ("webview", "app/web.tsx"),
        ("ota_updates", "app.json"),
        ("account_deletion", "app/(auth)/sign-up.tsx"),
        ("apple_signin", "app/(auth)/sign-up.tsx"),
        ("permission_strings", "package.json"),
        ("tracking_prompt", "package.json"),
        ("target_sdk", "app.json"),
    }
    assert res.stack == [{"framework": "Expo", "path": "."}]
    assert res.status.startswith("ran: Expo (.), 18 found")


def test_the_careful_expo_app_flags_nothing() -> None:
    res = scan(FIXTURES / "expo_careful")
    assert not res.findings, [f.summary for f in res.findings]
    assert res.stack == [{"framework": "Expo", "path": "."}]


def test_the_leaky_react_native_app_flags_every_kind() -> None:
    res = scan(FIXTURES / "rn_leaky")
    assert kinds(res) == {
        ("shipped_secret", ".env"),
        ("shipped_secret", "src/config.ts"),
        ("plain_storage", "src/session.ts"),
        ("cleartext", "android/app/src/main/AndroidManifest.xml"),
        ("cleartext", "android/app/src/main/res/xml/network_security_config.xml"),
        ("cleartext", "ios/FieldApp/Info.plist"),
        ("debug_release", "android/app/build.gradle"),
        ("debug_release", "android/app/src/main/AndroidManifest.xml"),
        ("webview", "src/WebScreen.tsx"),
        ("permission_strings", "package.json"),
        ("privacy_manifest", "package.json"),
        ("tracking_prompt", "package.json"),
        ("target_sdk", "android/build.gradle"),
    }
    assert res.stack == [{"framework": "React Native", "path": "."}]


def test_the_careful_react_native_app_flags_nothing() -> None:
    res = scan(FIXTURES / "rn_careful")
    assert not res.findings, [f.summary for f in res.findings]


def test_the_leaky_flutter_app_flags_every_kind() -> None:
    res = scan(FIXTURES / "flutter_leaky")
    assert kinds(res) == {
        ("shipped_secret", ".env"),
        ("shipped_secret", "lib/main.dart"),
        ("plain_storage", "lib/main.dart"),
        ("cleartext", "lib/main.dart"),
        ("cleartext", "android/app/src/main/AndroidManifest.xml"),
        ("debug_release", "android/app/build.gradle"),
        ("webview", "lib/main.dart"),
        ("account_deletion", "lib/main.dart"),
        ("apple_signin", "lib/login.dart"),
        ("permission_strings", "pubspec.yaml"),
        ("privacy_manifest", "pubspec.yaml"),
        ("tracking_prompt", "pubspec.yaml"),
        ("target_sdk", "android/app/build.gradle"),
    }
    assert res.stack == [{"framework": "Flutter", "path": "."}]


def test_the_careful_flutter_app_flags_nothing() -> None:
    res = scan(FIXTURES / "flutter_careful")
    assert not res.findings, [f.summary for f in res.findings]


def test_a_web_repo_gets_nothing_from_the_mobile_checks() -> None:
    res = scan(FIXTURES / "web_only")
    assert res.findings == [] and res.stack == []
    assert res.status == "ran: no mobile project found"


# --- findings: codes, categories, wording, evidence ------------------------------------------


def test_codes_categories_and_evidence() -> None:
    res = scan(FIXTURES / "expo_leaky")
    by = {(f.check_id.rsplit(".", 1)[-1], f.evidence["file"]): f for f in res.findings}
    expected = {
        "shipped_secret": "SF-SEC-728",
        "config_keys": "SF-SEC-729",
        "plain_storage": "SF-SEC-730",
        "cleartext": "SF-SEC-731",
        "debug_release": "SF-SEC-732",
        "webview": "SF-SEC-733",
        "ota_updates": "SF-SEC-734",
        "service_key_client": "SF-SEC-724",
        "account_deletion": "SF-SEC-901",
        "apple_signin": "SF-SEC-902",
        "permission_strings": "SF-SEC-903",
        "tracking_prompt": "SF-SEC-905",
        "target_sdk": "SF-SEC-906",
    }
    for (kind, _), f in by.items():
        assert resolve(f.check_id, "code").code == expected[kind], kind
        store = expected[kind].startswith("SF-SEC-9")
        assert f.category == (Category.store if store else Category.code), kind
        assert f.location == f"{REPO}/{f.evidence['file']}#{kind}"
        assert f.fix and f.evidence["link"].startswith(f"https://github.com/{REPO}/blob/{SHA}/")
        if store:
            assert f.severity == Severity.info and f.evidence["reference"]
            assert "it looks like" in f.summary.lower()
    assert by["shipped_secret", ".env"].severity == Severity.critical
    assert by["config_keys", "app.json"].severity == Severity.info
    assert by["cleartext", "app.json"].severity == Severity.medium
    # The Supabase client on AsyncStorage is mentioned as the documented default, softly.
    soft = by["plain_storage", "src/lib/supabase.ts"]
    assert soft.severity == Severity.info and "documented default" in soft.summary


def test_the_google_key_finding_asks_to_check_the_restriction() -> None:
    res = scan(FIXTURES / "expo_leaky")
    f = next(f for f in res.findings if f.evidence["file"] == "google-services.json")
    assert "Check that" in f.summary and "restricted" in f.summary and "AI" in f.summary
    assert "AIza" not in json.dumps(f.model_dump(mode="json"))  # the key is never stored


def test_no_key_value_or_code_is_stored() -> None:
    blob = json.dumps([f.model_dump(mode="json") for f in scan(FIXTURES / "expo_leaky").findings])
    for secret in ("sk-proj-abc123", "eyJ", "AIzaSy"):
        assert secret not in blob


def test_store_rules_have_their_own_subgroup_and_codes() -> None:
    kinds = (
        "account_deletion",
        "apple_signin",
        "permission_strings",
        "privacy_manifest",
        "tracking_prompt",
        "target_sdk",
    )
    for n, kind in enumerate(kinds, 901):
        code = resolve(f"code.store.{kind}")
        assert code.code == f"SF-SEC-{n}" and code.subgroup == 900
        assert code.preset and code.preset.refs and "store rule" in code.preset.why


# --- recognising a project -------------------------------------------------------------------


def test_a_monorepo_finds_the_app_in_a_subfolder_and_ignores_the_web_app(tmp_path: Path) -> None:
    root = write_repo(
        tmp_path,
        {
            "package.json": pkg(next="15.0.0"),
            "app/page.tsx": "localStorage.setItem('token', t); fetch('http://api.site.io/x')\n",
            "apps/mobile/package.json": pkg(expo="~52.0.0", **{"react-native": "0.76.0"}),
            "apps/mobile/.env": "EXPO_PUBLIC_OPENAI_API_KEY=sk-proj-abcdefghijklmnop\n",
        },
    )
    res = scan(root)
    assert res.stack == [{"framework": "Expo", "path": "apps/mobile"}]
    assert kinds(res) == {("shipped_secret", "apps/mobile/.env")}


@pytest.mark.parametrize(
    ("files", "framework"),
    [
        ({"package.json": pkg(**{"react-native": "0.76.0"})}, "React Native"),
        ({"package.json": pkg(**{"@capacitor/core": "6.0.0"})}, "Capacitor"),
        ({"package.json": pkg(**{"@capacitor/core": "6.0.0", "@ionic/react": "8.0.0"})}, "Ionic"),
        (
            {"mobile/pubspec.yaml": "name: a\ndependencies:\n  flutter:\n    sdk: flutter\n"},
            "Flutter",
        ),
        ({"App/App.xcodeproj/project.pbxproj": "x"}, "iOS"),
        ({"app/src/main/AndroidManifest.xml": "<manifest/>"}, "Android"),
    ],
)
def test_each_framework_is_recognised(
    tmp_path: Path, files: dict[str, str], framework: str
) -> None:
    res = scan(write_repo(tmp_path, files))
    assert [s["framework"] for s in res.stack] == [framework]


def test_a_dart_package_that_is_not_flutter_and_a_plain_react_app_are_not_mobile(
    tmp_path: Path,
) -> None:
    root = write_repo(
        tmp_path,
        {
            "pubspec.yaml": "name: a\ndependencies:\n  http: ^1.0.0\n",
            "web/package.json": pkg(react="19"),
        },
    )
    assert scan(root).stack == []
