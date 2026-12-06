"""SF-SEC codes for mobile apps (728 to 734, 743 to 749 and 757, in the 700 "Code" subgroup),
read from the repo as text: a secret in a value built into the app, Google or Firebase keys in
the app's config, sign-in tokens in unencrypted storage, plain http, debug settings in a release
build, a web view that runs JavaScript from outside input and over-the-air updates without code
signing; and for a native Android project what its manifest and its Java and Kotlin source show
(backups, parts open to other apps, secrets in the log, files open to every app, SQL joined from
text, web views that read files, keys written in the code) and its native C library (text copied
into a fixed-size buffer with no limit), which a native iOS project's Swift and
Objective-C share where the weakness is the same (core.codes.repo_mobile_apps has the rest),
worded like the build check's codes for an uploaded APK (core.codes.build). A service_role key in
app code reuses SF-SEC-724. The words are ours. Where the repo can't prove it, the text says "it
looks like" and names what could make it a false alarm.
Uses: core.codes.model. Used by: core.codes, worker.jobs.code_mobile.
"""

from core.codes.model import Code, Preset, Snippet

PREFIX = "code.mobile."
S = ("code_scan",)
EXPO_ENV = ("Expo: Environment variables", "https://docs.expo.dev/guides/environment-variables/")
EXPO_STORAGE = ("Expo: SecureStore", "https://docs.expo.dev/versions/latest/sdk/securestore/")
ANDROID_NSC = (
    "Android: Network security configuration",
    "https://developer.android.com/privacy-and-security/security-config",
)
APPLE_ATS = (
    "Apple: Preventing insecure network connections",
    "https://developer.apple.com/documentation/security/preventing-insecure-network-connections",
)
GOOGLE_KEYS = (
    "Google Cloud: Restrict an API key",
    "https://cloud.google.com/docs/authentication/api-keys#securing_an_api_key",
)
EXPO_SIGNING = ("Expo: Code signing for updates", "https://docs.expo.dev/eas-update/code-signing/")
OWASP_MASVS = ("OWASP MASVS", "https://mas.owasp.org/MASVS/")
ANDROID_MANIFEST = (
    "Android: the application element of the manifest",
    "https://developer.android.com/guide/topics/manifest/application-element",
)
ANDROID_EXPORTED = (
    "Android: android:exported",
    "https://developer.android.com/privacy-and-security/risks/android-exported",
)
ANDROID_LOGS = (
    "Android: log info disclosure",
    "https://developer.android.com/privacy-and-security/risks/log-info-disclosure",
)
ANDROID_STORAGE = (
    "Android: data and file storage overview",
    "https://developer.android.com/training/data-storage",
)
ANDROID_SQL = (
    "Android: SQL injection",
    "https://developer.android.com/privacy-and-security/risks/sql-injection",
)
ANDROID_WEBVIEW = (
    "Android: WebView native bridges",
    "https://developer.android.com/privacy-and-security/risks/insecure-webview-native-bridges",
)
ANDROID_KEYS = (
    "Android: hardcoded cryptographic secrets",
    "https://developer.android.com/privacy-and-security/risks/hardcoded-cryptographic-secrets",
)
APPLE = "https://developer.apple.com/documentation/"
APPLE_KEYCHAIN = (
    "Apple: Adding a password to the keychain",
    APPLE + "security/adding-a-password-to-the-keychain",
)
APPLE_LOGGER = ("Apple: Logger", APPLE + "os/logger")
APPLE_WEBVIEW = ("Apple: WKWebView", APPLE + "webkit/wkwebview")
APPLE_KEYS = (
    "Apple: Storing CryptoKit keys in the keychain",
    APPLE + "cryptokit/storing-cryptokit-keys-in-the-keychain",
)
SQLITE_BIND = (
    "SQLite: binding values to prepared statements",
    "https://www.sqlite.org/c3ref/bind_blob.html",
)

REPO_MOBILE: list[Code] = [
    Code(
        "SF-SEC-728",
        "Secret in a value built into the mobile app",
        (PREFIX + "shipped_secret",),
        attack=("T1552.001",),
        sources=S,
        preset=Preset(
            why="Anything built into a mobile app can be read by anyone who installs it: the "
            "value is copied into the app's files, and unpacking them takes minutes. A variable "
            "with a public prefix (EXPO_PUBLIC_, VITE_), a value in the app's config or a "
            "compiled-in default is not hidden, whatever the file is called.",
            steps=(
                "Revoke the key at the service that issued it and make a new one: treat it as "
                "public.",
                "Keep the new key on a server you run (an API route or edge function) and have "
                "the app call that, signed in as the user.",
                "Keep only keys that are public by design in the app (Supabase anon key, Stripe "
                "pk_, Firebase web config).",
            ),
            snippet=Snippet(
                ".env",
                "OPENAI_API_KEY=...                  # server only, never in the app\n"
                "EXPO_PUBLIC_API_URL=https://api.example.com   # a public address is fine",
            ),
            false_alarm="The name says secret but the value is a public key, or the variable is "
            "only read at build time and never reaches the app's code.",
            refs=(EXPO_ENV, OWASP_MASVS),
        ),
        owasp=("A02",),
        cwe=(798,),
    ),
    Code(
        "SF-SEC-729",
        "Google or Firebase key in the app's config files",
        (PREFIX + "config_keys",),
        sources=S,
        preset=Preset(
            why="A Firebase or Google API key in google-services.json, GoogleService-Info.plist "
            "or the app config is meant to be there: it names your project, it isn't a password. "
            "What protects it is the restriction set in Google Cloud. An unrestricted key can "
            "be used against any Google API enabled on the project, including paid ones such as "
            "AI. The repo can't show the restriction, so check that it is set.",
            steps=(
                "In Google Cloud, open the key and set an application restriction (your Android "
                "package and signing certificate, or your iOS bundle id).",
                "Set an API restriction: only the APIs the app calls.",
                "Turn off Google APIs on the project that the app does not use.",
            ),
            false_alarm="The key already has both restrictions, which this scan can't see.",
            refs=(GOOGLE_KEYS,),
        ),
        owasp=("A02",),
        cwe=(200,),
    ),
    Code(
        "SF-SEC-730",
        "Sign-in token kept in unencrypted app storage",
        (PREFIX + "plain_storage",),
        sources=S,
        preset=Preset(
            why="It looks like a sign-in token, session or password is saved in storage that is "
            "not encrypted (AsyncStorage, SharedPreferences, localStorage, UserDefaults, a plain "
            "file). On a rooted or "
            "jailbroken phone, or in a device backup, those files can be read. The platform "
            "keystores (iOS Keychain, Android Keystore) exist for this. Supabase's own client "
            "uses AsyncStorage by default; that is documented, and moving to a secure store "
            "is the stricter choice.",
            steps=(
                "Keep tokens in expo-secure-store, react-native-keychain or "
                "flutter_secure_storage.",
                "For Supabase, pass a storage adapter that keeps the session in the secure store.",
                "In a native iOS app, keep them in the Keychain (SecItemAdd), not in "
                "UserDefaults or a file.",
                "Keep non-secret settings in AsyncStorage or UserDefaults as before.",
            ),
            snippet=Snippet(
                "Expo",
                "import * as SecureStore from 'expo-secure-store'\n"
                "await SecureStore.setItemAsync('session', token)",
            ),
            examples=(
                Snippet(
                    "Swift",
                    'SecItemAdd([kSecClass: kSecClassGenericPassword, kSecAttrAccount: "session",\n'
                    "  kSecValueData: Data(token.utf8),\n"
                    "  kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly]\n"
                    "  as CFDictionary, nil)",
                ),
            ),
            false_alarm="The stored value is not a secret (a theme, a language) or the token is "
            "short-lived and low-value.",
            refs=(EXPO_STORAGE, APPLE_KEYCHAIN, OWASP_MASVS),
        ),
        owasp=("A04",),
        cwe=(312,),
    ),
    Code(
        "SF-SEC-731",
        "Mobile app allows plain http",
        (PREFIX + "cleartext",),
        sources=S,
        preset=Preset(
            why="The app is set to allow plain http, or points at an http address. Anything "
            "sent that way can be read or changed by whoever shares the network: a cafe's wifi, "
            "a hotel, a hostile hotspot. Phones block plain http by default; this turns the "
            "protection off.",
            steps=(
                "Serve the API over https and use the https address in the app.",
                "Remove usesCleartextTraffic and NSAllowsArbitraryLoads from release builds.",
                "If a local development server needs http, allow it only in the debug build.",
            ),
            snippet=Snippet(
                "AndroidManifest.xml",
                '<application android:usesCleartextTraffic="false" ...>',
            ),
            false_alarm="The setting lives in a debug-only file this scan did not tell apart, "
            "or the http address is a local development server.",
            refs=(ANDROID_NSC, APPLE_ATS),
        ),
        owasp=("A04",),
        cwe=(319,),
    ),
    Code(
        "SF-SEC-732",
        "Debug or development setting in the release build",
        (PREFIX + "debug_release",),
        sources=S,
        preset=Preset(
            why="It looks like a debug or development setting reaches the app people install: a "
            "debuggable flag, a localhost or staging address as the default, or source maps "
            "shipped inside the app. A debuggable Android app lets anyone attach a debugger "
            "and read its data; the others hand out how the app is built.",
            steps=(
                "Remove android:debuggable from the manifest: the build tools set it per build "
                "type.",
                "Use the production address as the default and set test addresses only for "
                "development builds.",
                "Keep source maps out of the shipped app and upload them to your error tracker "
                "instead.",
            ),
            false_alarm="The setting sits in a debug build type or a development-only file.",
            refs=(OWASP_MASVS,),
        ),
        owasp=("A02",),
        cwe=(489,),
    ),
    Code(
        "SF-SEC-733",
        "Web view runs JavaScript from outside input",
        (PREFIX + "webview", PREFIX + "webview_script"),
        sources=S,
        preset=Preset(
            why="It looks like a web view, which runs JavaScript, loads an address that comes "
            "from outside the app (a link, a route parameter), accepts any origin while the app "
            "injects JavaScript into it, or shows a page or runs a script built from a value "
            "the app didn't write. A crafted link or value can then run script of an "
            "attacker's choosing inside your app, next to its bridges and sign-in.",
            steps=(
                "Check the address against a list of hosts you trust before loading it.",
                "Set originWhitelist to those hosts, not '*'.",
                "Don't inject JavaScript or expose a message bridge to pages you don't own.",
                "Escape a value before it goes into a page or a script, or hand it over as "
                "JSON (iOS: callAsyncJavaScript with arguments).",
            ),
            snippet=Snippet(
                "React Native",
                "<WebView originWhitelist={['https://app.example.com']}\n"
                "  source={{ uri: 'https://app.example.com/help' }} />",
            ),
            false_alarm="The address is checked in code this scan doesn't link to the web view, "
            "or the value is the app's own.",
            refs=(APPLE_WEBVIEW, OWASP_MASVS),
        ),
        owasp=("A05",),
        cwe=(79,),
    ),
    Code(
        "SF-SEC-734",
        "Over-the-air updates without code signing",
        (PREFIX + "ota_updates",),
        sources=S,
        preset=Preset(
            why="The app pulls updates over the air (Expo Updates, EAS Update) and the config "
            "shows no code signing. That is not a hole in the app. It is account hygiene: "
            "whoever gets into your Expo account can publish code that every install runs, "
            "and signing makes the app refuse an update you didn't sign yourself.",
            steps=(
                "Turn on two-factor sign-in for your Expo account and its robot tokens.",
                "Set up code signing for updates if the app handles sensitive data.",
            ),
            false_alarm="Signing is set up in a place this scan can't read (an EAS secret, a "
            "build script).",
            refs=(EXPO_SIGNING,),
        ),
        owasp=("A08",),
        cwe=(494,),
    ),
    # 743-749: a native Android project's manifest and Java or Kotlin source
    # (worker.jobs.code_mobile.android_manifest and android_code).
    Code(
        "SF-SEC-743",
        "App data can be backed up off the phone, in your code",
        (PREFIX + "allow_backup",),
        sources=S,
        preset=Preset(
            why="With backups allowed, the app's private files (login tokens, a local database) "
            "are copied to the user's cloud backup and to a new phone, and on older Android "
            "versions can be pulled off the phone over USB.",
            steps=(
                "If nothing needs restoring on a new phone, set android:allowBackup to false.",
                "Otherwise name what may be backed up: android:dataExtractionRules (Android 12 "
                "and later) and android:fullBackupContent, leaving out tokens and private data.",
            ),
            snippet=Snippet("AndroidManifest.xml", '<application android:allowBackup="false" ...>'),
            false_alarm="The app keeps nothing private on the phone, or its backup rules "
            "already leave the private files out (we don't read those rules).",
            refs=(ANDROID_MANIFEST,),
        ),
        owasp=("A02",),
        cwe=(530,),
    ),
    Code(
        "SF-SEC-744",
        "Part of the app is open to other apps, in your code",
        (PREFIX + "exported",),
        sources=S,
        preset=Preset(
            why="An exported activity, service, receiver or provider can be started or sent "
            "data by any other app on the phone. If it trusts what it receives, another app can "
            "make yours do things or hand over data.",
            steps=(
                'Set android:exported="false" on every part only your own app uses.',
                "For a part other apps must reach, add android:permission, or check the caller "
                "and treat everything in the intent as untrusted input.",
            ),
            snippet=Snippet(
                "AndroidManifest.xml",
                '<service android:name=".SyncService" android:exported="false" />',
            ),
            false_alarm="The part is meant to be public: a share target, a link handler, a "
            "widget, a receiver for a system broadcast.",
            refs=(ANDROID_EXPORTED,),
        ),
        owasp=("A01",),
        cwe=(926,),
    ),
    Code(
        "SF-SEC-745",
        "Secret written to the phone's log",
        (PREFIX + "log_secrets",),
        sources=S,
        preset=Preset(
            why="It looks like the app writes a password, a token or a key to the phone's log. "
            "The log can be read with a USB cable and by tools that have log access, and it is "
            "copied into bug reports. A secret written there is no longer secret.",
            steps=(
                "Remove the log line, or log that the step happened without the value.",
                "Keep debug logging out of release builds (strip Log.d and Log.v with R8 rules).",
                "On iOS, log with Logger instead of NSLog: it hides values unless they are "
                "marked public.",
            ),
            snippet=Snippet("Kotlin", 'Log.d(TAG, "login ok for user ${user.id}")'),
            examples=(Snippet("Swift", 'logger.info("login ok for user \\(user.id)")'),),
            false_alarm="The name says password or token but holds something harmless, such as "
            "a yes or no, or the line only runs in a debug build.",
            refs=(ANDROID_LOGS, APPLE_LOGGER, OWASP_MASVS),
        ),
        owasp=("A09",),
        cwe=(532,),
    ),
    Code(
        "SF-SEC-746",
        "File open to every app on the phone",
        (PREFIX + "world_readable",),
        sources=S,
        preset=Preset(
            why="The app opens a file or a settings store in a mode that lets every other app "
            "on the phone read or change it. Android has warned against these modes for years "
            "and newer versions refuse them. Whatever is saved there, any app can take or "
            "alter.",
            steps=(
                "Use MODE_PRIVATE, the default.",
                "To share a file with another app on purpose, use a FileProvider and grant "
                "access to that one file.",
            ),
            snippet=Snippet(
                "Kotlin", 'val prefs = getSharedPreferences("settings", Context.MODE_PRIVATE)'
            ),
            false_alarm="The code only runs on an old Android version the app no longer supports.",
            refs=(ANDROID_STORAGE, OWASP_MASVS),
        ),
        owasp=("A01",),
        cwe=(732,),
    ),
    Code(
        "SF-SEC-747",
        "SQL built from strings in the app's own database",
        (PREFIX + "local_sql",),
        sources=S,
        preset=Preset(
            why="The app puts a database query together by joining pieces of text. If one "
            "piece comes from a text field, a link or another app, it can change the query "
            "itself. Through an exported provider, another app can read or change the app's "
            "data that way (SQL injection).",
            steps=(
                "Write ? where a value goes and pass the values as the selection arguments.",
                "Or use Room, which does this for you.",
                "On iOS, write ? and bind the values (sqlite3_bind_text, or FMDB's "
                "executeQuery with values).",
            ),
            snippet=Snippet(
                "Kotlin",
                'db.rawQuery("SELECT * FROM notes WHERE owner = ?", arrayOf(owner))',
            ),
            examples=(
                Snippet(
                    "Swift",
                    'let rows = try db.executeQuery("SELECT * FROM notes WHERE owner = ?",\n'
                    "  values: [owner])",
                ),
            ),
            false_alarm="Every joined piece is a constant of the app's own, such as a table name.",
            refs=(ANDROID_SQL, SQLITE_BIND),
        ),
        owasp=("A05",),
        cwe=(89,),
    ),
    Code(
        "SF-SEC-748",
        "Web view can reach the app's files or code",
        (PREFIX + "webview_files",),
        sources=S,
        preset=Preset(
            why="A web view is a small browser inside the app. This one may read files from "
            "the phone, or it runs JavaScript and hands pages an object of the app's own code "
            "(a JavaScript interface, a script message handler). "
            "A page loaded in it, or a script injected into one, could read the app's private "
            "files or call into the app.",
            steps=(
                "Turn file access off (setAllowFileAccess(false)) and never turn on "
                "setAllowUniversalAccessFromFileURLs or setAllowFileAccessFromFileURLs.",
                "Load only https pages you own, and remove addJavascriptInterface or offer it "
                "only to those pages.",
                "To show the app's own files, use WebViewAssetLoader.",
                "On iOS, move off UIWebView, keep allowFileAccessFromFileURLs and "
                "allowUniversalAccessFromFileURLs off, and add message handlers only to web "
                "views that show your own pages.",
            ),
            false_alarm="The web view only ever shows pages that ship inside the app.",
            refs=(ANDROID_WEBVIEW, APPLE_WEBVIEW, OWASP_MASVS),
        ),
        owasp=("A02",),
        cwe=(749,),
    ),
    Code(
        "SF-SEC-749",
        "Encryption key written in the app's code",
        (PREFIX + "fixed_key",),
        attack=("T1552.001",),
        sources=S,
        preset=Preset(
            why="The key the app encrypts with, or the starting value (IV) that should change "
            "every time, is written in the code. Everyone who downloads the app can read it "
            "out, so whatever it protects can be decrypted by anyone. A fixed IV also lets "
            "someone see when two encrypted values are the same.",
            steps=(
                "Create the key in the Android Keystore, which keeps it out of the app's files; "
                "on iOS, make it with CryptoKit and keep it in the Keychain.",
                "Make a new random IV for every encryption and store it next to the result.",
                "Treat anything encrypted with the old key as readable.",
            ),
            snippet=Snippet(
                "Kotlin",
                "val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }",
            ),
            false_alarm="The value is a test vector in code that never ships.",
            refs=(ANDROID_KEYS, APPLE_KEYS, OWASP_MASVS),
        ),
        owasp=("A04",),
        cwe=(321,),
    ),
    Code(
        "SF-SEC-757",
        "Text from outside copied into a fixed-size buffer in the app's native code",
        (PREFIX + "native_copy",),
        sources=S,
        preset=Preset(
            why="The app's C or C++ library copies text the Java side handed over (from a text "
            "field, a link or another app) into a buffer of fixed size with strcpy, strcat, "
            "sprintf or memcpy by the text's own length. Text longer than the buffer writes "
            "over the memory next to it: the app crashes, and a crafted text can change what "
            "the library does next.",
            steps=(
                "Check the length before copying, or copy with a limit: snprintf(buf, sizeof "
                'buf, "%s", text), or strlcpy where the platform has it.',
                "Better still, keep the text in Java or Kotlin and pass the library only what it "
                "needs.",
            ),
            snippet=Snippet(
                "C",
                'char code[20];\nsnprintf(code, sizeof code, "%s", input);',
            ),
            false_alarm="The Java side already limits the text to fewer characters than the "
            "buffer holds, in code this scan didn't link.",
            refs=(OWASP_MASVS,),
        ),
        owasp=("A06",),
        cwe=(120,),
    ),
]
