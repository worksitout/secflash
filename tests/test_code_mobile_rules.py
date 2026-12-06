"""Tests for the mobile rules one by one (worker.jobs.code_mobile): what each security rule decides
and leaves alone (public keys, placeholders, local addresses, debug source sets, checked hosts),
the store rules (account deletion, Sign in with Apple, purpose texts, privacy manifest, tracking
prompt, Android target level) and unreadable files. Cases are written into a temp folder.

Uses: worker.jobs.code_mobile, tests.code_mobile_helpers. Used by: pytest.
"""

import json
from pathlib import Path

import pytest

from core.findings import Category, FindingIn, Severity
from tests.code_mobile_helpers import REPO, kinds, pkg, scan, write_repo
from worker.jobs import code_mobile
from worker.jobs.code_mobile import store_android

# --- security rules: what decides, and what is left alone ------------------------------------


def _expo(files: dict[str, str], tmp_path: Path) -> code_mobile.MobileScan:
    return scan(write_repo(tmp_path, {"package.json": pkg(expo="~52.0.0"), **files}))


def test_public_keys_are_not_secrets(tmp_path: Path) -> None:
    res = _expo(
        {
            ".env": "EXPO_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_live_abcdefghijklmnopqrstuvwx\n"
            "EXPO_PUBLIC_SUPABASE_ANON_KEY=anon\nEXPO_PUBLIC_API_URL=https://api.x.io\n"
            # not public-prefixed: stays on the build machine
            "OPENAI_API_KEY=sk-abcdefghijklmnop\n",
            "app.json": json.dumps({"expo": {"extra": {"apiUrl": "https://x.io"}}}),
        },
        tmp_path,
    )
    assert res.findings == []


def test_a_secret_name_with_a_placeholder_value_is_left_alone(tmp_path: Path) -> None:
    res = _expo(
        {".env.example": "EXPO_PUBLIC_OPENAI_API_KEY=\nEXPO_PUBLIC_X_SECRET=your-secret\n"},
        tmp_path,
    )
    assert res.findings == []


def test_a_secret_read_in_code_is_found_by_its_name(tmp_path: Path) -> None:
    res = _expo(
        {
            "src/ai.ts": "const k = process.env.EXPO_PUBLIC_ANTHROPIC_API_KEY\n"
            "// EXPO_PUBLIC_GROQ_API_KEY\n"
        },
        tmp_path,
    )
    (f,) = res.findings
    assert (
        f.evidence["lines"] == [1] and "ANTHROPIC" in f.summary and f.severity == Severity.critical
    )


def test_a_gitleaks_finding_on_the_same_line_is_not_repeated(tmp_path: Path) -> None:
    files = {".env": "EXPO_PUBLIC_OPENAI_API_KEY=sk-proj-abcdefghijklmnop\n"}
    root = write_repo(tmp_path, {"package.json": pkg(expo="~52.0.0"), **files})
    leak = FindingIn(
        check_id="code.secret.openai-api-key",
        category=Category.code,
        severity=Severity.critical,
        title="leak",
        location=f"{REPO}/.env#abc:1",
        evidence={"file": ".env", "line": 1},
    )
    assert kinds(scan(root)) == {("shipped_secret", ".env")}
    assert scan(root, [leak]).findings == []


def test_a_service_role_issue_the_web_rule_already_filed_is_not_repeated(tmp_path: Path) -> None:
    files = {"src/a.ts": "createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY)\n"}
    root = write_repo(tmp_path, {"package.json": pkg(expo="~52.0.0"), **files})
    taken = FindingIn(
        check_id="code.rule.service_key_client",
        category=Category.code,
        severity=Severity.critical,
        title="t",
        location=f"{REPO}/src/a.ts#service_key_client",
    )
    assert kinds(scan(root)) == {("service_key_client", "src/a.ts")}
    assert scan(root, [taken]).findings == []


def test_service_role_in_server_folders_and_comments_is_not_app_code(tmp_path: Path) -> None:
    res = _expo(
        {
            "supabase/functions/x/index.ts": "createClient(u, Deno.env.get('SERVICE_ROLE'))\n",
            "src/b.ts": "// never use the service_role key here\nexport const a = 1\n",
        },
        tmp_path,
    )
    assert res.findings == []


def test_asyncstorage_for_a_theme_is_not_flagged_but_a_session_is(tmp_path: Path) -> None:
    res = _expo(
        {
            "a.ts": "AsyncStorage.setItem('theme', 'dark')\nAsyncStorage.setItem('fcm_token', t)\n",
            "b.ts": "AsyncStorage.setItem('supabase.session', s)\n",
        },
        tmp_path,
    )
    assert kinds(res) == {("plain_storage", "b.ts")}


def test_capacitor_localstorage_token_is_flagged(tmp_path: Path) -> None:
    root = write_repo(
        tmp_path,
        {
            "package.json": pkg(**{"@capacitor/core": "6.0.0"}),
            "src/auth.ts": "localStorage.setItem('jwt', t)\n"
            "Preferences.set({ key: 'locale', value: 'en' })\n",
        },
    )
    assert kinds(scan(root)) == {("plain_storage", "src/auth.ts")}


def test_plain_http_to_local_and_namespace_addresses_is_not_flagged(tmp_path: Path) -> None:
    res = _expo(
        {
            "a.ts": "const API_URL = __DEV__ ? 'http://localhost:3000' : 'https://api.x.io'\n",
            "b.ts": "const xmlns = 'http://www.w3.org/2000/svg'\nconst api = 'http://10.0.2.2:8000/api'\n",
            "AndroidManifest.xml": '<application android:usesCleartextTraffic="false"/>',
        },
        tmp_path,
    )
    assert ("cleartext", "a.ts") not in kinds(res) and ("cleartext", "b.ts") not in kinds(res)
    assert ("debug_release", "a.ts") not in kinds(res)  # behind __DEV__
    assert ("cleartext", "AndroidManifest.xml") not in kinds(res)


def test_cleartext_only_for_a_local_host_in_the_network_config_is_fine(tmp_path: Path) -> None:
    cfg = (
        '<network-security-config><domain-config cleartextTrafficPermitted="true">'
        '<domain includeSubdomains="true">10.0.2.2</domain></domain-config>'
        "</network-security-config>"
    )
    res = _expo({"android/app/src/main/res/xml/network_security_config.xml": cfg}, tmp_path)
    assert res.findings == []


def test_debuggable_in_a_debug_source_set_is_not_flagged(tmp_path: Path) -> None:
    res = _expo(
        {"android/app/src/debug/AndroidManifest.xml": '<application android:debuggable="true"/>'},
        tmp_path,
    )
    assert res.findings == []


def test_capacitor_source_maps_in_the_production_build(tmp_path: Path) -> None:
    root = write_repo(
        tmp_path,
        {
            "package.json": pkg(**{"@capacitor/core": "6.0.0"}),
            "vite.config.ts": "export default { build: { sourcemap: true } }\n",
        },
    )
    assert kinds(scan(root)) == {("debug_release", "vite.config.ts")}


def test_a_web_view_with_a_checked_host_or_a_fixed_address_is_fine(tmp_path: Path) -> None:
    ok = (
        "const { url } = useLocalSearchParams()\nconst ALLOWED_HOSTS = ['a.io']\n"
        "<WebView source={{ uri: url }} />\n"
    )
    fixed = "<WebView originWhitelist={['https://a.io']} source={{ uri: 'https://a.io' }} />\n"
    assert _expo({"a.tsx": ok, "b.tsx": fixed}, tmp_path).findings == []


def test_a_web_view_loading_a_variable_taken_from_the_route_is_flagged(tmp_path: Path) -> None:
    code = "const { link } = route.params\nreturn <WebView source={{ uri: link }} />\n"
    assert kinds(_expo({"a.tsx": code}, tmp_path)) == {("webview", "a.tsx")}


def test_updates_with_code_signing_or_without_updates_are_fine(tmp_path: Path) -> None:
    signed = {
        "expo": {"updates": {"url": "https://u.expo.dev/x", "codeSigningCertificate": "c.pem"}}
    }
    assert _expo({"app.json": json.dumps(signed)}, tmp_path).findings == []


# --- store rules ------------------------------------------------------------------------------


def test_account_deletion_is_found_on_the_server_side_too(tmp_path: Path) -> None:
    signup = {"app/sign-up.tsx": "await supabase.auth.signUp({ email, password })\n"}
    assert kinds(_expo(signup, tmp_path / "a")) == {("account_deletion", "app/sign-up.tsx")}
    with_fn = {**signup, "supabase/functions/delete-account/index.ts": "export {}\n"}
    assert _expo(with_fn, tmp_path / "b").findings == []
    with_call = {**signup, "api/users.py": "def remove(u):\n    admin.auth.admin.deleteUser(u)\n"}
    assert _expo(with_call, tmp_path / "c").findings == []


def test_a_sign_up_screen_alone_counts_as_account_creation(tmp_path: Path) -> None:
    res = _expo({"app/signup.tsx": "export default () => null\n"}, tmp_path)
    assert kinds(res) == {("account_deletion", "app/signup.tsx")}


def test_no_sign_up_no_account_deletion_finding(tmp_path: Path) -> None:
    assert _expo({"app/index.tsx": "export default () => null\n"}, tmp_path).findings == []


def test_sign_in_with_apple_is_not_asked_of_an_app_with_only_its_own_login(tmp_path: Path) -> None:
    res = _expo({"a.ts": "supabase.auth.signInWithPassword({ email, password })\n"}, tmp_path)
    assert res.findings == []


def test_google_sign_in_with_the_apple_option_is_fine(tmp_path: Path) -> None:
    code = "GoogleSignin.signIn()\nAppleAuthentication.signInAsync({})\n"
    assert _expo({"a.ts": code}, tmp_path).findings == []


def test_a_purpose_text_in_info_plist_or_a_plugin_satisfies_the_rule(tmp_path: Path) -> None:
    plist = (
        "<dict><key>NSCameraUsageDescription</key>"
        "<string>We use the camera to scan your receipts.</string></dict>"
    )
    root = write_repo(
        tmp_path,
        {
            "package.json": pkg(**{"react-native": "0.76.0", "expo-camera": "1.0.0"}),
            "ios/A.xcodeproj/project.pbxproj": "x",
            "ios/A/PrivacyInfo.xcprivacy": "<plist/>",
            "ios/A/Info.plist": plist,
        },
    )
    assert scan(root).findings == []
    placeholder = plist.replace("We use the camera to scan your receipts.", "TODO")
    (root / "ios/A/Info.plist").write_text(placeholder, encoding="utf-8")
    assert kinds(scan(root)) == {("permission_strings", "package.json")}


def test_a_privacy_manifest_is_not_asked_of_an_expo_app_without_an_ios_folder(
    tmp_path: Path,
) -> None:
    assert _expo({"app/index.tsx": "x\n"}, tmp_path).findings == []


def test_a_tracking_library_with_a_prompt_is_fine(tmp_path: Path) -> None:
    root = write_repo(
        tmp_path,
        {
            "package.json": pkg(
                expo="~52", **{"react-native-appsflyer": "6", "expo-tracking-transparency": "5"}
            )
        },
    )
    assert scan(root).findings == []


def test_target_sdk_reads_the_constant_and_skips_variables(tmp_path: Path) -> None:
    assert store_android.MIN_TARGET_SDK >= 35
    below = store_android.MIN_TARGET_SDK - 1
    at_least = store_android.MIN_TARGET_SDK
    files = {
        "package.json": pkg(**{"react-native": "0.76.0"}),
        "android/app/build.gradle": f"android {{ defaultConfig {{ targetSdk {below} }} }}\n",
        "android/app2/build.gradle": "android { defaultConfig { targetSdk = ext.v } }\n",
        "android/app3/build.gradle": f"android {{ defaultConfig {{ targetSdk {at_least} }} }}\n",
    }
    res = scan(write_repo(tmp_path, files))
    assert kinds(res) == {("target_sdk", "android/app/build.gradle")}
    assert "Google Play" in res.findings[0].summary


def test_wear_os_and_tv_apps_are_not_held_to_the_phone_level(tmp_path: Path) -> None:
    files = {
        "app/src/main/AndroidManifest.xml": (
            '<manifest><uses-feature android:name="android.hardware.type.watch"/></manifest>'
        ),
        "app/build.gradle": "android { defaultConfig { targetSdk 34 } }\n",
    }
    assert scan(write_repo(tmp_path, files)).findings == []


# --- unreadable files ---------------------------------------------------------------------------


def test_an_unreadable_file_holds_open_issues_and_stops_absence_rules(tmp_path: Path) -> None:
    big = "x" * 600_000
    root = write_repo(
        tmp_path,
        {
            "package.json": pkg(expo="~52.0.0"),
            "app/sign-up.tsx": "supabase.auth.signUp({})\n",
            "big.ts": big,
            ".env": "EXPO_PUBLIC_OPENAI_API_KEY=sk-abcdefghijklmnop\n",
        },
    )
    res = scan(root)
    assert kinds(res) == {("shipped_secret", ".env")}  # account_deletion needs every file read
    assert res.unread == {"big.ts"}
    assert res.keep_open("code.store.account_deletion", {"file": "app/sign-up.tsx"})
    assert res.keep_open("code.mobile.shipped_secret", {"file": "big.ts"})
    assert not res.keep_open("code.mobile.shipped_secret", {"file": ".env"})
    assert not res.keep_open("code.rule.no_auth", {"file": "big.ts"})


def test_symlinks_are_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("EXPO_PUBLIC_OPENAI_API_KEY=sk-abcdefghijklmnop\n", encoding="utf-8")
    root = tmp_path / "repo"
    write_repo(root, {"package.json": pkg(expo="~52.0.0")})
    try:
        (root / ".env").symlink_to(outside)
    except OSError:
        pytest.skip("symlinks not allowed here")
    res = scan(root)
    assert res.findings == []
