"""SF-EXP codes for a mobile build file the owner uploaded (601 to 623 and the catch-all 699, in
Exposure's 600 "Mobile build" subgroup: what anyone who downloads the build can read out of it),
with our preset text: what an Android APK's manifest, signing and contents, or an iOS IPA's
Info.plist and provisioning profile, say. The build check (worker.jobs.build) reads the file; it
never installs or runs it. Passes come from a build that was really read (the check reports
them), not from `passed` here: an APK says nothing about iOS. Security's 900 subgroup holds the
store rules read from a repo (core.codes.repo_store), which is why these are not there.
Uses: core.codes.model. Used by: core.codes, worker.jobs.build.
"""

from core.codes.model import Code, Preset, Snippet

S = ("build_check",)
ANDROID_MANIFEST = (
    "Android: the application element of the manifest",
    "https://developer.android.com/guide/topics/manifest/application-element",
)
ANDROID_NETWORK = (
    "Android: network security configuration",
    "https://developer.android.com/privacy-and-security/security-config",
)
ANDROID_EXPORTED = (
    "Android: android:exported",
    "https://developer.android.com/privacy-and-security/risks/android-exported",
)
ANDROID_LINKS = (
    "Android: verify app links",
    "https://developer.android.com/training/app-links/verify-android-applinks",
)
ANDROID_SIGNING = (
    "Android: sign your app",
    "https://developer.android.com/studio/publish/app-signing",
)
MASVS = ("OWASP MASVS", "https://mas.owasp.org/MASVS/")
APPLE_ATS = (
    "Apple: preventing insecure network connections",
    "https://developer.apple.com/documentation/security/preventing-insecure-network-connections",
)
APPLE_LINKS = (
    "Apple: allowing apps and websites to link to your content",
    "https://developer.apple.com/documentation/xcode/allowing-apps-and-websites-to-link-to-your-content",
)

BUILD: list[Code] = [
    Code(
        "SF-EXP-601",
        "Mobile build can be debugged",
        ("build.debuggable",),
        sources=S,
        preset=Preset(
            why="A debuggable build lets anyone with the phone and a USB cable attach a "
            "debugger, read the app's private files and change what it does while it runs.",
            steps=(
                "Build the release variant: Gradle sets debuggable to false for it.",
                "Search the manifest and build files for debuggable true and remove it.",
                "Upload the release build here to check it again.",
            ),
            snippet=Snippet(
                "build.gradle", "buildTypes {\n  release {\n    debuggable false\n  }\n}"
            ),
            false_alarm="You uploaded a debug build on purpose, to look at it. It is still not "
            "the file to hand to users.",
            refs=(ANDROID_MANIFEST, MASVS),
        ),
        owasp=("A02",),
        cwe=(489,),
    ),
    Code(
        "SF-EXP-602",
        "Mobile build signed with the debug certificate",
        ("build.debug_cert",),
        sources=S,
        preset=Preset(
            why="Every Android Studio has the same kind of debug key with a known password, so "
            "a debug signature proves nothing about who made the build. The stores refuse it, "
            "and an update signed with another key can't replace it on a phone.",
            steps=(
                "Create an upload key (keytool, or Android Studio: Generate Signed Bundle).",
                "Point the release signingConfig at it, with the passwords outside the repo.",
                "Build and upload the release variant.",
            ),
            false_alarm="A debug build uploaded on purpose.",
            refs=(ANDROID_SIGNING,),
        ),
        owasp=("A02",),
        cwe=(1392,),
    ),
    Code(
        "SF-EXP-603",
        "App data can be backed up off the phone",
        ("build.allow_backup",),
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
        "SF-EXP-604",
        "Mobile build allows plain http",
        ("build.cleartext",),
        sources=S,
        preset=Preset(
            why="Over plain http anyone on the same Wi-Fi, or anywhere between the phone and "
            "your server, can read and change what the app sends and receives.",
            steps=(
                "Use https for every address the app calls.",
                "Remove android:usesCleartextTraffic, and cleartextTrafficPermitted from the "
                "network security config.",
                "For a local dev server, keep the exception in a debug-only config (src/debug).",
            ),
            snippet=Snippet(
                "res/xml/network_security_config.xml",
                '<network-security-config>\n  <base-config cleartextTrafficPermitted="false" />\n'
                "</network-security-config>",
            ),
            false_alarm="The only hosts allowed are localhost or the emulator's address, left "
            "from development; they do no harm on a real phone, but belong in the debug config.",
            refs=(ANDROID_NETWORK,),
        ),
        owasp=("A04",),
        cwe=(319,),
    ),
    Code(
        "SF-EXP-605",
        "Mobile build trusts certificates added on the phone",
        ("build.user_certs",),
        sources=S,
        preset=Preset(
            why="Android apps trust only the system's certificate authorities by default. "
            "Trusting user-added ones too means that anyone who gets a certificate installed "
            "on the phone (a proxy tool, a work profile, malware) can read the app's https "
            "traffic.",
            steps=(
                'Move <certificates src="user" /> into <debug-overrides>.',
                "Keep base-config and domain-config to the system certificates.",
            ),
            snippet=Snippet(
                "res/xml/network_security_config.xml",
                "<network-security-config>\n  <debug-overrides>\n    <trust-anchors>\n"
                '      <certificates src="user" />\n    </trust-anchors>\n  </debug-overrides>\n'
                "</network-security-config>",
            ),
            false_alarm="The app is meant to work behind a company's inspecting proxy, or lets "
            "people connect to servers with their own certificates.",
            refs=(ANDROID_NETWORK,),
        ),
        owasp=("A04",),
        cwe=(295,),
    ),
    Code(
        "SF-EXP-606",
        "Part of the app is open to other apps",
        ("build.exported",),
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
            "widget, a receiver for a system broadcast. Libraries add some of these themselves.",
            refs=(ANDROID_EXPORTED,),
        ),
        owasp=("A01",),
        cwe=(926,),
    ),
    Code(
        "SF-EXP-607",
        "App link another app can claim",
        ("build.deep_link",),
        sources=S,
        preset=Preset(
            why="Any app can register the same custom link scheme, and for web links without "
            "verification Android asks the user which app to open. A login code or token sent "
            "through such a link can land in another app.",
            steps=(
                'For https links, add android:autoVerify="true" and publish '
                "/.well-known/assetlinks.json on the site.",
                "Don't send secrets through a custom scheme; for sign-in use PKCE.",
                "Check every value a link carries before acting on it.",
            ),
            false_alarm="The links only open a screen and carry nothing secret.",
            refs=(ANDROID_LINKS,),
        ),
        owasp=("A01",),
        cwe=(939,),
    ),
    Code(
        "SF-EXP-608",
        "Sensitive permissions in the mobile build",
        ("build.permissions",),
        sources=S,
        preset=Preset(
            why="Each sensitive permission is data or a feature the app can reach once the "
            "user agrees, and something an attacker gets if the app is taken over. Google Play "
            "asks for a declaration or a review for some of them and can reject the build.",
            steps=(
                "Remove the permissions the app doesn't use.",
                'A library may add one: remove it with tools:node="remove" in your manifest.',
                "For the ones you keep, fill in the Play Console declarations.",
            ),
            false_alarm="The app needs every one of them for what it does.",
            refs=(
                (
                    "Google Play: permissions and APIs that access sensitive information",
                    "https://support.google.com/googleplay/android-developer/answer/9888170",
                ),
            ),
        ),
    ),
    Code(
        "SF-EXP-609",
        "Source map shipped in the mobile build",
        ("build.source_map",),
        sources=S,
        preset=Preset(
            why="A source map turns the app's bundled JavaScript back into the code you wrote, "
            "with file names, comments and often every source file's content. Anyone can unzip "
            "the build and read it.",
            steps=(
                "Turn source maps off for the release bundle, or write them outside the app.",
                "Upload them to your error tracker during the build, then delete them.",
            ),
            false_alarm="The app is open source anyway.",
        ),
        owasp=("A02",),
        cwe=(540,),
    ),
    Code(
        "SF-EXP-610",
        "Development or staging address in the mobile build",
        ("build.dev_address",),
        sources=S,
        preset=Preset(
            why="An address of a developer's computer, a tunnel or a staging server in a build "
            "means it may have been built with test settings, and it tells a reader where your "
            "less protected systems are.",
            steps=(
                "Build the release with the production environment file.",
                "Keep test addresses in debug-only config, not in shared code.",
            ),
            false_alarm="A library names localhost for its own tooling, or the word in the "
            "host name (dev, stage) is part of a real product name. We read addresses as text "
            "and can't tell whether the app calls them.",
        ),
        owasp=("A02",),
        cwe=(489,),
    ),
    Code(
        "SF-EXP-611",
        "Plain http address in the mobile build",
        ("build.http_address",),
        sources=S,
        preset=Preset(
            why="If the app calls an http:// address, that traffic can be read and changed on "
            "the way. Android and iOS block it unless the build also allows plain http.",
            steps=("Change each address the app calls to https://.",),
            false_alarm="The address is only a name inside a library (a namespace, a "
            "documentation link) and is never called. We read addresses as text and can't "
            "tell.",
        ),
        owasp=("A04",),
        cwe=(319,),
    ),
    Code(
        "SF-EXP-612",
        "Secret key in the mobile build",
        ("build.key.",),
        attack=("T1552.001",),
        sources=S,
        preset=Preset(
            why="A build file is a zip anyone can download and unpack. A secret key inside it "
            "is a key everyone has: they can use the service as you, on your bill, with your "
            "data.",
            steps=(
                "Revoke the key at the service that issued it and create a new one.",
                "Keep the new key on your server; let the app call your server, which calls "
                "the service.",
                "Build again and upload the new build to check it.",
            ),
            false_alarm="The text only looks like a key (a sample in a library, a hash). We "
            "never try a key, so we can't tell a live one from a dead one.",
        ),
        owasp=("A07",),
        cwe=(798,),
    ),
    Code(
        "SF-EXP-613",
        "Public key in the mobile build",
        ("build.public_key.",),
        sources=S,
        preset=Preset(
            why="Some keys are made to ship in an app: a Google API key for Firebase or Maps, "
            "a Stripe publishable key, a Supabase anon key. They are safe only with their "
            "restrictions on; without them, others can use the key on your bill or read your "
            "data.",
            steps=(
                "Google API key: restrict it to your Android package and signing certificate "
                "(or iOS bundle ID) and to the APIs the app uses.",
                "Supabase anon key: turn on Row Level Security on every table.",
                "Stripe publishable key: nothing to do.",
            ),
            false_alarm="The restrictions are already set. We can't see them from the build.",
        ),
        owasp=("A02",),
        cwe=(1188,),
    ),
    Code(
        "SF-EXP-620",
        "iOS build allows plain http",
        ("build.ios.ats",),
        sources=S,
        preset=Preset(
            why="App Transport Security makes iOS refuse plain http. An exception lets "
            "traffic through that anyone on the way can read and change.",
            steps=(
                "Remove NSAllowsArbitraryLoads from Info.plist.",
                "Use https; if one host can't, name only that host under NSExceptionDomains.",
            ),
            false_alarm="The exception covers only localhost, left from development.",
            refs=(APPLE_ATS,),
        ),
        owasp=("A04",),
        cwe=(319,),
    ),
    Code(
        "SF-EXP-621",
        "iOS build made with a development profile",
        ("build.ios.dev_profile",),
        sources=S,
        preset=Preset(
            why="A development profile sets get-task-allow, which lets a debugger attach to "
            "the app and read its memory. Such a build also runs only on the devices listed "
            "in the profile.",
            steps=(
                "In Xcode, archive the app and export it with a distribution profile.",
                "Upload that build here to check it again.",
            ),
            false_alarm="A development build uploaded on purpose.",
        ),
        owasp=("A02",),
        cwe=(489,),
    ),
    Code(
        "SF-EXP-622",
        "iOS link scheme another app can claim",
        ("build.ios.url_scheme",),
        sources=S,
        preset=Preset(
            why="iOS doesn't reserve a custom link scheme for one app. Another app can "
            "register the same one and receive a login code or token sent through it.",
            steps=(
                "Use universal links (https with an apple-app-site-association file) for "
                "anything secret.",
                "For sign-in, use ASWebAuthenticationSession with PKCE.",
                "Check every value a link carries before acting on it.",
            ),
            false_alarm="The scheme only opens a screen and carries nothing secret.",
            refs=(APPLE_LINKS,),
        ),
        owasp=("A01",),
        cwe=(939,),
    ),
    Code(
        "SF-EXP-623",
        "iOS permission reason missing or too short",
        ("build.ios.usage",),
        sources=S,
        preset=Preset(
            why="iOS shows this text when the app asks for the camera, location and the like. "
            "App Store review rejects a build whose reason is empty or doesn't say what the "
            "data is used for.",
            steps=("Write one plain sentence for each permission: what the app does with it.",),
            false_alarm="The reason is short but clear, or it is translated in the "
            "InfoPlist.strings files (we read Info.plist only).",
        ),
    ),
    Code(
        "SF-EXP-699",
        "Other mobile build finding",
        ("build.",),
        sources=S,
        catch_all=True,
    ),
]
