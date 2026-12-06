"""Tests for the native Android part of the mobile checks (worker.jobs.code_mobile): what the
manifest says (debuggable, backups, plain http, parts open to other apps) and what the Java and
Kotlin source does (secrets in the log, plain SharedPreferences, files open to every app, SQL
joined from text, web views that read files, a key or IV written in the code). A leaky and a
careful sample project live in tests/fixtures/code_mobile; the small cases are written into a
temp folder.

Uses: worker.jobs.code_mobile, tests.code_mobile_helpers, core.codes. Used by: pytest.
"""

import json
from pathlib import Path

import pytest

from core.codes import resolve
from core.findings import Severity
from tests.code_mobile_helpers import FIXTURES, kinds, scan, write_repo
from worker.jobs.code_mobile import android_code, android_manifest, android_native

MANIFEST = "app/src/main/AndroidManifest.xml"
PKG = "app/src/main/java/com/example/vault"
JNI = "app/src/main/jni/vault.c"
ANDROID = "http://schemas.android.com/apk/res/android"


def _security(res: object) -> set[tuple[str, str]]:
    return {k for k in kinds(res) if k[0] != "target_sdk"}  # type: ignore[arg-type]


def _by_kind(res: object, kind: str) -> object:
    return next(f for f in res.findings if f.check_id.endswith("." + kind))  # type: ignore[attr-defined]


def _manifest(body: str, application: str = "") -> str:
    return (
        f'<manifest xmlns:android="{ANDROID}">\n<application {application}>\n{body}\n'
        "</application>\n</manifest>\n"
    )


# --- the sample projects ----------------------------------------------------------------------


def test_the_leaky_android_project_flags_every_kind() -> None:
    res = scan(FIXTURES / "android_leaky")
    assert res.stack == [{"framework": "Android", "path": "."}]
    assert _security(res) == {
        ("debug_release", MANIFEST),
        ("cleartext", MANIFEST),
        ("allow_backup", MANIFEST),
        ("exported", MANIFEST),
        ("log_secrets", f"{PKG}/LoginActivity.java"),
        ("plain_storage", f"{PKG}/LoginActivity.java"),
        ("world_readable", f"{PKG}/LoginActivity.java"),
        ("local_sql", f"{PKG}/NotesDb.java"),
        ("fixed_key", f"{PKG}/Crypto.kt"),
        ("webview_files", f"{PKG}/HelpScreen.kt"),
        ("log_secrets", f"{PKG}/HelpScreen.kt"),
        ("plain_storage", f"{PKG}/Draft.java"),
        ("native_copy", JNI),
        ("shipped_secret", JNI),
    }


def test_the_careful_android_project_flags_nothing() -> None:
    res = scan(FIXTURES / "android_careful")
    assert res.stack == [{"framework": "Android", "path": "."}]
    assert _security(res) == set()


def test_exported_parts_are_listed_like_the_build_check_lists_them() -> None:
    res = scan(FIXTURES / "android_leaky")
    exported = _by_kind(res, "exported")
    found = exported.evidence["found"]  # type: ignore[attr-defined]
    assert len(found) == 4 and exported.severity == Severity.medium  # type: ignore[attr-defined]
    text = " | ".join(found)
    assert 'the activity TransferActivity is exported with android:exported="true"' in text
    assert "the activity ShareActivity is exported through its intent filter" in text
    assert "target level 28" in text
    assert "the service SyncService" in text and "the provider NotesProvider" in text
    # Left out: the launcher, a receiver behind a permission, a part that says false, a comment.
    for name in ("LoginActivity", "BootReceiver", "SettingsActivity", "OldService"):
        assert name not in text
    assert resolve(exported.check_id).code == "SF-SEC-744"  # type: ignore[attr-defined]
    backup = _by_kind(res, "allow_backup")
    assert backup.severity == Severity.info  # type: ignore[attr-defined]
    assert resolve(backup.check_id).code == "SF-SEC-743"  # type: ignore[attr-defined]


def test_codes_lines_and_no_values() -> None:
    res = scan(FIXTURES / "android_leaky")
    codes = {f.check_id.rsplit(".", 1)[-1]: resolve(f.check_id).code for f in res.findings}
    assert codes["log_secrets"] == "SF-SEC-745" and codes["world_readable"] == "SF-SEC-746"
    assert codes["local_sql"] == "SF-SEC-747" and codes["webview_files"] == "SF-SEC-748"
    assert codes["fixed_key"] == "SF-SEC-749" and codes["plain_storage"] == "SF-SEC-730"
    sql = _by_kind(res, "local_sql")
    assert sql.evidence["lines"] == [11, 16]  # type: ignore[attr-defined]
    assert "CREATE TABLE" not in json.dumps(sql.evidence)  # type: ignore[attr-defined]
    key = _by_kind(res, "fixed_key")
    assert key.evidence["places"] == 2 and key.severity == Severity.medium  # type: ignore[attr-defined]
    stored = json.dumps([f.model_dump(mode="json") for f in res.findings])
    assert "0123456789abcdef" not in stored  # the key's value is never copied


def test_a_test_source_set_is_not_read() -> None:
    res = scan(FIXTURES / "android_leaky")
    assert not any("CryptoTest" in f.evidence["file"] for f in res.findings)


# --- finding the project ----------------------------------------------------------------------


def test_a_project_a_few_folders_down_is_still_found(tmp_path: Path) -> None:
    """A zip of a repo often has the repo's folder at the top, and the app one folder below."""
    deep = f"bank-main/Bank/{MANIFEST}"
    root = write_repo(tmp_path, {deep: _manifest("", 'android:debuggable="true"')})
    res = scan(root)
    assert res.stack == [{"framework": "Android", "path": "bank-main/Bank"}]
    assert kinds(res) == {("debug_release", deep)}


# --- the manifest -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("gradle", "expected"),
    [
        ("android { defaultConfig { targetSdkVersion 30 } }", 1),
        ("android { defaultConfig { targetSdk = 34 } }", 0),  # the build refuses it there
        ("android { }", 0),  # no target level to go by: not guessed
    ],
)
def test_an_intent_filter_only_opens_a_part_below_target_level_31(
    tmp_path: Path, gradle: str, expected: int
) -> None:
    part = (
        '<receiver android:name=".PushReceiver"><intent-filter>'
        '<action android:name="com.example.PUSH"/></intent-filter></receiver>'
    )
    root = write_repo(tmp_path, {MANIFEST: _manifest(part), "app/build.gradle": gradle})
    found = [f for f in scan(root).findings if f.check_id.endswith(".exported")]
    assert len(found) == expected


def test_a_home_screen_widgets_receiver_is_meant_to_be_open(tmp_path: Path) -> None:
    widget = (
        '<receiver android:name=".NotesWidget" android:exported="true"><intent-filter>'
        '<action android:name="android.appwidget.action.APPWIDGET_UPDATE"/></intent-filter>'
        '<meta-data android:name="android.appwidget.provider" android:resource="@xml/w"/>'
        "</receiver>"
    )
    media = (
        '<service android:name=".Player" android:exported="true"><intent-filter>'
        '<action android:name="android.media.browse.MediaBrowserService"/></intent-filter>'
        "</service>"
        '<receiver android:name="androidx.media.session.MediaButtonReceiver" '
        'android:exported="true"></receiver>'
    )
    other = '<receiver android:name=".Alarm" android:exported="true"></receiver>'
    root = write_repo(tmp_path, {MANIFEST: _manifest(widget + media + other)})
    (found,) = [f for f in scan(root).findings if f.check_id.endswith(".exported")]
    assert len(found.evidence["found"]) == 1 and "Alarm" in found.evidence["found"][0]


def test_a_receiver_only_the_system_can_reach_is_not_open(tmp_path: Path) -> None:
    def receiver(name: str, *actions: str) -> str:
        acts = "".join(f'<action android:name="{a}"/>' for a in actions)
        return (
            f'<receiver android:name=".{name}" android:exported="true">'
            f"<intent-filter>{acts}</intent-filter></receiver>"
        )

    parts = (
        receiver("Power", "android.intent.action.ACTION_POWER_CONNECTED")
        + receiver("Net", "android.net.conn.CONNECTIVITY_CHANGE")
        + receiver("Buttons", "android.intent.action.MEDIA_BUTTON")
        + '<service android:name=".Wear" android:exported="true"><intent-filter>'
        '<action android:name="com.google.android.gms.wearable.MESSAGE_RECEIVED"/>'
        "</intent-filter></service>"
        # One protected action and one any app may send: still open.
         + receiver("Mixed", "android.intent.action.BOOT_COMPLETED", "com.example.SYNC_NOW")
    )
    root = write_repo(tmp_path, {MANIFEST: _manifest(parts)})
    (found,) = [f for f in scan(root).findings if f.check_id.endswith(".exported")]
    assert len(found.evidence["found"]) == 1 and "Mixed" in found.evidence["found"][0]


def test_a_permission_on_the_application_guards_every_part(tmp_path: Path) -> None:
    part = '<service android:name=".Sync" android:exported="true"/>'
    root = write_repo(
        tmp_path, {MANIFEST: _manifest(part, 'android:permission="com.example.INTERNAL"')}
    )
    assert _security(scan(root)) == set()


def test_backup_rules_are_named_and_a_debug_manifest_is_skipped(tmp_path: Path) -> None:
    app = 'android:allowBackup="true" android:dataExtractionRules="@xml/rules"'
    root = write_repo(
        tmp_path,
        {
            MANIFEST: _manifest("", app),
            "app/src/debug/AndroidManifest.xml": _manifest(
                '<service android:name=".Dev" android:exported="true"/>',
                'android:allowBackup="true"',
            ),
        },
    )
    res = scan(root)
    assert _security(res) == {("allow_backup", MANIFEST)}
    assert "backup rules are named" in _by_kind(res, "allow_backup").summary  # type: ignore[attr-defined]


def test_the_manifest_rule_reads_only_android_projects(tmp_path: Path) -> None:
    root = write_repo(tmp_path, {"ios/App.xcodeproj/project.pbxproj": "// !$*UTF8*$!\n"})
    res = scan(root)
    assert [p["framework"] for p in res.stack] == ["iOS"]
    assert all(f.check_id.startswith("code.store.") for f in res.findings)
    assert android_manifest.EXPLICIT_FROM == 31


# --- Java and Kotlin, case by case ------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "code", "kind"),
    [
        ("A.java", 'Log.e("Auth", "bad pin " + pin);', "log_secrets"),
        ("A.kt", 'Timber.d("api key ${config.apiKey}")', "log_secrets"),
        ("A.java", "System.out.println(passwordField.getText());", "log_secrets"),
        ("A.kt", "prefs.edit().putString(KEY_REFRESH_TOKEN, value).apply()", "plain_storage"),
        ("A.java", 'openFileOutput("notes.txt", Context.MODE_WORLD_WRITEABLE);', "world_readable"),
        ("A.java", "file.setReadable(true, false);", "world_readable"),
        ("A.kt", "db.execSQL(\"DELETE FROM notes WHERE name = '$name'\")", "local_sql"),
        (
            "A.java",
            "db.rawQuery(String.format(\"SELECT * FROM t WHERE a = '%s'\", a), null);",
            "local_sql",
        ),
        (
            "A.java",
            'db.rawQuery("SELECT * FROM u WHERE user = \'" + typed.getText().toString()'
            ' + "\'", null);',
            "local_sql",
        ),
        ("A.java", "settings.setAllowFileAccessFromFileURLs(true);", "webview_files"),
        ("A.java", 'Log.e("pay", "failed for credit card: " + typed.getText());', "log_secrets"),
        (
            "A.java",
            'String key = "sixteen byte key";\nbyte[] raw = key.getBytes("UTF-8");\n'
            'void run(byte[] raw) { new SecretKeySpec(raw, "AES"); }',
            "fixed_key",
        ),
        ("A.java", 'new SecretKeySpec("sixteen byte key".getBytes(), "AES");', "fixed_key"),
        ("A.java", "new IvParameterSpec(new byte[] {1, 2, 3, 4, 5, 6, 7, 8});", "fixed_key"),
        ("A.kt", "val iv = IvParameterSpec(byteArrayOf(0, 0, 0, 0, 0, 0, 0, 0))", "fixed_key"),
        (
            "A.java",
            "File sdir = Environment.getExternalStorageDirectory();\n"
            'FileWriter fw = new FileWriter(new File(sdir, "uinfo.txt"));',
            "world_readable",
        ),
        (
            "A.java",
            "settings.setJavaScriptEnabled(true);\nweb.loadUrl(uriText.getText().toString());",
            "webview_script",
        ),
        (
            "A.java",
            'settings.setJavaScriptEnabled(true);\nweb.loadUrl("file://" + dir + "/page.html");',
            "webview_script",
        ),
        (
            "A.java",
            'if (key.getText().toString().equals("vendorsecretkey")) { open(); }',
            "shipped_secret",
        ),
        ("A.kt", 'if (pin.text.toString() == "8642397531") unlock()', "shipped_secret"),
        # Typed text kept in a name first, or a literal kept in a name.
        (
            "A.kt",
            'val post = editText2.text.toString()\nif (post == "F1ag_0n3") { win() }',
            "shipped_secret",
        ),
        (
            "A.kt",
            'private val promoCode: String = "NEW2019"\n'
            "if (promo.text.toString().equals(promoCode, ignoreCase = true)) free()",
            "shipped_secret",
        ),
        # A log message made a line above.
        (
            "A.kt",
            'val logMessage = "User: ${user.text} Password: ${password.text}"\n'
            'Log.i("Info", logMessage)',
            "log_secrets",
        ),
        # A Kotlin writer over a temporary file, with the text made a line above.
        (
            "A.kt",
            'val f = File.createTempFile("u", "tmp", dir)\nval fw = FileWriter(f)\n'
            'val data = "pw ${password.text}"\nfw.write(data)',
            "plain_storage",
        ),
        ("A.java", 'DESKeySpec spec = new DESKeySpec("8bytekey".getBytes());', "fixed_key"),
        # Encryption that can be broken, MD5 of a PIN.
        ("A.java", 'Cipher c = Cipher.getInstance("DES");', "weak_crypto"),
        ("A.java", 'Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");', "weak_crypto"),
        ("A.kt", 'val c = Cipher.getInstance("AES")', "weak_crypto"),
        (
            "A.kt",
            'val md = MessageDigest.getInstance("MD5").digest(pinValue.toByteArray())',
            "weak_crypto",
        ),
        # A one-time code on the clipboard.
        (
            "A.kt",
            'val clip = ClipData.newPlainText("CC Card", otp.toString())\n'
            "clipboard.setPrimaryClip(clip)",
            "clipboard",
        ),
        # HTML from an intent or a scan in a web view with JavaScript on.
        (
            "A.kt",
            "web.settings.javaScriptEnabled = true\n"
            'web.loadData(intent.getStringExtra("html"), "text/html", "UTF-8")',
            "webview_script",
        ),
        (
            "A.kt",
            "web.settings.javaScriptEnabled = true\nval scanned = it.text\n"
            'val html = """\n<p>$scanned</p>\n"""\nweb.loadData(html, "text/html", "UTF-8")',
            "webview_script",
        ),
        # Objects read back from external storage.
        (
            "A.java",
            'String path = getExternalFilesDir(null) + "/user.dat";\n'
            "ObjectInputStream ois = new ObjectInputStream(new FileInputStream(path));",
            "unarchive",
        ),
    ],
)
def test_each_source_rule_catches_its_case(name: str, code: str, kind: str) -> None:
    assert {p.kind for p in android_code.check_text(name, code)} == {kind}


@pytest.mark.parametrize(
    ("name", "code"),
    [
        ("A.java", 'Log.d(TAG, "wrong password");'),  # the word in a message, no value
        ("A.java", 'Log.d(TAG, "token length " + token.length());'),
        ("A.kt", 'Log.d(TAG, "password field shown: $passwordFieldVisible")'),
        ("A.java", 'prefs.edit().putString("language", lang).apply();'),
        ("A.java", 'prefs.edit().putString("push_token", fcm).apply();'),  # not a sign-in secret
        ("A.java", 'getSharedPreferences("s", Context.MODE_PRIVATE);'),
        ("A.java", 'db.rawQuery("SELECT * FROM t WHERE id = ?", new String[] {id});'),
        ("A.java", 'db.execSQL("DROP TABLE IF EXISTS " + TABLE_NAME);'),  # a constant
        # A migration's defaults: the clock and the app's own settings, not what a person typed.
        ("A.kt", 'db.execSQL("ALTER TABLE a ADD COLUMN t INTEGER DEFAULT ${System.nanoTime()}")'),
        ("A.kt", 'db.execSQL("ALTER TABLE a ADD COLUMN n INTEGER DEFAULT ${Defaults.sync.value}")'),
        ("A.java", 'db.execSQL("ALTER TABLE a ADD COLUMN k TEXT DEFAULT \'" + Keys.EMPTY + "\'");'),
        ("A.java", "settings.setAllowFileAccess(false);"),
        ("A.kt", 'if (BuildConfig.DEBUG) {\n    Log.d(TAG, "token=$token")\n}'),
        ("A.java", 'Log.d(TAG, "wrong password for " + userName);'),
        ("A.java", 'Log.d(TAG, "password: " + typed.length());'),
        ("A.java", 'web.addJavascriptInterface(bridge, "app");'),  # JavaScript is not on
        ("A.java", 'new SecretKeySpec(keyFromKeystore.getEncoded(), "AES");'),
        ("A.kt", "val spec = IvParameterSpec(iv)"),
        ("A.py", "Log.d(TAG, password)"),  # not Java or Kotlin
        # Only read from shared storage, or saved to a public folder made for sharing.
        ("A.java", "File f = new File(Environment.getExternalStorageDirectory(), name);"),
        ("A.kt", "save(Environment.getExternalStoragePublicDirectory(DIRECTORY_PICTURES))"),
        ("A.java", "web.loadUrl(uriText.getText().toString());"),  # JavaScript is not on
        (
            "A.java",
            'settings.setJavaScriptEnabled(true);\nweb.loadUrl("https://example.com/help");',
        ),
        ("A.java", 'if (choice.getText().toString().equals("yes")) { next(); }'),  # too short
        # A number, an id or a list of ids joined bare into SQL; a database upgrade.
        ("A.kt", 'db.execSQL("DELETE FROM notes WHERE id = $id")'),
        ("A.java", 'db.execSQL("UPDATE t SET a=1 WHERE id IN (" + getItemIds(items) + ")");'),
        # Saved screen state and a request's extras are not settings stores.
        ("A.java", 'outState.putString("password", password);'),
        ("A.java", "requestExtras.putString(KEY_AUTH, encode(user, password));"),
        # The log's tag holds a class name with "Token" in it.
        ("A.kt", 'val TAG = PoTokenProvider::class.simpleName\nLog.e(TAG, "could not load", e)'),
        ("A.java", 'Cipher c = Cipher.getInstance("AES/GCM/NoPadding");'),
        ("A.java", 'MessageDigest md = MessageDigest.getInstance("MD5");\nmd.update(fileBytes);'),
        (
            "A.kt",
            'val clip = ClipData.newPlainText("link", shareUrl)\nclipboard.setPrimaryClip(clip)',
        ),
        # The app's own HTML, or JavaScript off.
        (
            "A.kt",
            "web.settings.javaScriptEnabled = true\n"
            'web.loadData(getString(R.string.help), "text/html", null)',
        ),
        ("A.kt", 'web.loadData(intent.getStringExtra("html"), "text/html", "UTF-8")'),
        (
            "A.java",
            "ObjectInputStream ois = new ObjectInputStream(\n"
            "    new FileInputStream(new File(getFilesDir(), n)));",
        ),
        ("A.kt", 'val name = field.text.toString()\nif (name == "new") reset()'),  # too short
    ],
)
def test_each_source_rule_leaves_the_careful_case_alone(name: str, code: str) -> None:
    assert android_code.check_text(name, code) == []


def test_severity_follows_what_is_at_stake() -> None:
    def one(code: str) -> Severity:
        (place,) = android_code.check_text("A.java", code)
        return place.severity

    assert one('prefs.edit().putString("password", p).apply();') == Severity.medium
    assert one('prefs.edit().putString("session", s).apply();') == Severity.info
    assert one("settings.setAllowFileAccess(true);") == Severity.info
    assert one("settings.setAllowUniversalAccessFromFileURLs(true);") == Severity.medium


def test_a_password_written_as_typed_into_the_apps_database_is_plain_storage() -> None:
    """The joined SQL is local_sql; that it keeps the password as typed is plain_storage, on the
    same line. A hashed value, a read, or a row with no password is not."""
    code = (
        "EditText pwd = (EditText) findViewById(R.id.pwd);\n"
        'db.execSQL("INSERT INTO accounts VALUES (\'" + usr.getText().toString() + "\', \'"'
        ' + pwd.getText().toString() + "\');");\n'
    )
    places = android_code.check_text("A.java", code)
    assert {(p.kind, p.line) for p in places} == {("local_sql", 2), ("plain_storage", 2)}
    stored = next(p for p in places if p.kind == "plain_storage")
    assert stored.severity == Severity.medium and "pwd" in stored.what
    for careful in (
        'db.execSQL("INSERT INTO accounts VALUES (\'" + user + "\', \'" + hash(pass) + "\')");',
        'db.rawQuery("SELECT * FROM accounts WHERE pass = \'" + password + "\'", null);',
        'db.execSQL("UPDATE notes SET title = \'" + title + "\'");',
    ):
        assert "plain_storage" not in {p.kind for p in android_code.check_text("A.java", careful)}


def test_a_file_with_encrypted_preferences_is_left_alone() -> None:
    code = (
        "val prefs = EncryptedSharedPreferences.create(context, name, key, a, b)\n"
        'prefs.edit().putString("auth_token", token).apply()\n'
    )
    assert android_code.check_text("Session.kt", code) == []


def test_a_password_in_a_temporary_file_and_the_native_library() -> None:
    """DIVA's shapes (score round 4): credentials written to a createTempFile file, a key
    #defined in the JNI library and compared with what comes in, and strcpy of the handed-over
    text into a fixed buffer. Lines, the new code and no values."""
    draft = (FIXTURES / "android_leaky" / PKG / "Draft.java").read_text(encoding="utf-8")
    (temp,) = android_code.check_text(f"{PKG}/Draft.java", draft)
    assert (temp.kind, temp.line, temp.severity) == ("plain_storage", 11, Severity.medium)
    assert "password" in temp.what and "draft" in temp.what
    native = (FIXTURES / "android_leaky" / JNI).read_text(encoding="utf-8")
    places = android_native.check_text(JNI, native)
    assert {(p.kind, p.line) for p in places} == {("shipped_secret", 8), ("native_copy", 19)}
    assert all("harbour" not in p.what for p in places)
    careful = (FIXTURES / "android_careful" / JNI).read_text(encoding="utf-8")
    assert android_native.check_text(JNI, careful) == []
    res = scan(FIXTURES / "android_leaky")
    assert resolve(_by_kind(res, "native_copy").check_id).code == "SF-SEC-757"  # type: ignore[attr-defined]
    # C outside the native folders, or with no JNI, is not read.
    assert android_native.check_text("tools/gen.c", "int main(void) { return 0; }") == []
