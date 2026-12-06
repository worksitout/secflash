"""SF-SEC codes for store readiness (901 to 906, the 900 "Store rules" subgroup): things Apple's App
Store Review Guidelines and Google Play policy ask for that the repo can show or fail to show. They
are not security findings: category "store", severity info, and no score takes points for them.
Each says "it looks like" and names what could make it a false alarm. Rules differ by app type
and region, and the reviewers decide; the text says so. Read from the repo as text.
Uses: core.codes.model. Used by: core.codes, worker.jobs.code_mobile.
"""

from core.codes.model import Code, Preset

PREFIX = "code.store."
S = ("code_scan",)
APPLE = ("App Store Review Guidelines", "https://developer.apple.com/app-store/review/guidelines/")
PLAY_DELETE = (
    "Google Play: Account deletion requirements",
    "https://support.google.com/googleplay/android-developer/answer/13327111",
)
PLAY_TARGET = (
    "Google Play: Target API level requirements",
    "https://support.google.com/googleplay/android-developer/answer/11926878",
)
APPLE_PURPOSE = (
    "Apple: Requesting access to protected resources",
    "https://developer.apple.com/documentation/uikit/requesting-access-to-protected-resources",
)
APPLE_MANIFEST = (
    "Apple: Privacy manifest files",
    "https://developer.apple.com/documentation/bundleresources/privacy-manifest-files",
)
APPLE_ATT = (
    "Apple: User privacy and data use (App Tracking Transparency)",
    "https://developer.apple.com/app-store/user-privacy-and-data-use/",
)

REPO_STORE: list[Code] = [
    Code(
        "SF-SEC-901",
        "App lets people sign up but shows no way to delete the account",
        (PREFIX + "account_deletion",),
        sources=S,
        preset=Preset(
            why="It looks like the app creates accounts and the code shows no way to delete one "
            "from inside the app. Apple's guideline 5.1.1(v) says an app that supports account "
            "creation must also offer account deletion within the app. Google Play's account "
            "deletion requirement asks apps that let people create an account in the app to "
            "offer a way to delete it in the app and from a web page. A store review can "
            "reject an update for it. This is a store rule, not a security problem.",
            steps=(
                "Add a delete-account action in the app's settings that asks to confirm.",
                "Delete the user's account and their data on the server, in a function or "
                "route that checks who is asking (for Supabase, auth.admin.deleteUser from an "
                "edge function).",
                "Add the web page address for deletion to your Google Play data safety form.",
            ),
            false_alarm="Deletion exists under a name or in a file this scan doesn't connect, or "
            "the app has no account creation of its own.",
            refs=(APPLE, PLAY_DELETE),
        ),
    ),
    Code(
        "SF-SEC-902",
        "Third-party sign-in without Sign in with Apple",
        (PREFIX + "apple_signin",),
        sources=S,
        preset=Preset(
            why="It looks like the iOS app signs people in with a third-party service (Google, "
            "Facebook and the like) and offers no Sign in with Apple. Apple's guideline 4.8 "
            "says an app that uses a third-party or social login for the user's primary "
            "account must also offer an equivalent login service that limits data collected to "
            "name and email, lets the user keep their email private, and doesn't collect app "
            "interactions for advertising without consent. Sign in with Apple meets that; "
            "another service could too. Apps that use only their own sign-in, some education, "
            "enterprise and government apps, and clients for one third-party service are "
            "exempt. This is a store rule, not a security problem.",
            steps=(
                "Add Sign in with Apple next to the other sign-in buttons "
                "(expo-apple-authentication, sign_in_with_apple).",
                "Or offer another login service that meets the three points of guideline 4.8.",
            ),
            false_alarm="The app is exempt (it is a client for one service, or an enterprise "
            "app), Google is used for a feature and not to sign in, or the equivalent option "
            "is in code this scan doesn't recognise.",
            refs=(APPLE,),
        ),
    ),
    Code(
        "SF-SEC-903",
        "iOS permission used without a purpose text",
        (PREFIX + "permission_strings",),
        sources=S,
        preset=Preset(
            why="It looks like the app uses an iOS permission (camera, photos, location, "
            "microphone, contacts, Face ID) and the project has no purpose text for it, or only "
            "a placeholder. Guideline 5.1.1(ii) asks that purpose strings clearly and "
            "completely describe your use of the data, and App Store Connect rejects an upload "
            "that uses a protected resource without one. This is a store rule, not a security "
            "problem.",
            steps=(
                "Add the matching NS...UsageDescription to Info.plist, or to ios.infoPlist in "
                "the Expo config.",
                "Say what the app does with it, in the user's words: 'We use the camera to "
                "scan the code on your receipt.'",
            ),
            false_alarm="The text is added by a plugin or a build step this scan can't read, or "
            "the code names a package it never calls for that permission.",
            refs=(APPLE, APPLE_PURPOSE),
        ),
    ),
    Code(
        "SF-SEC-904",
        "iOS project without a privacy manifest",
        (PREFIX + "privacy_manifest",),
        sources=S,
        preset=Preset(
            why="It looks like the iOS project has no PrivacyInfo.xcprivacy file. Apple asks "
            "apps to declare, in a privacy manifest, the reasons they use certain system APIs "
            "and what data they collect, and App Store Connect rejects uploads that use those "
            "APIs without a declaration. Whether yours needs one depends on the APIs your "
            "code and its libraries call. Expo projects without an ios folder can't be judged "
            "from the repo, so they are not checked. This is a store rule, not a security "
            "problem.",
            steps=(
                "Add a PrivacyInfo.xcprivacy to the app target and list the required-reason "
                "APIs you use and the data you collect.",
                "Update the libraries that ship their own manifests.",
            ),
            false_alarm="The manifest is generated at build time, or neither your code nor its "
            "libraries use a required-reason API.",
            refs=(APPLE_MANIFEST,),
        ),
    ),
    Code(
        "SF-SEC-905",
        "Tracking or ads library without a tracking prompt",
        (PREFIX + "tracking_prompt",),
        sources=S,
        preset=Preset(
            why="It looks like the app includes an advertising or attribution library that "
            "tracks people across other companies' apps and sites, and the code shows no App "
            "Tracking Transparency prompt. Guideline 5.1.2(i) says to track people you must get "
            "their permission through the App Tracking Transparency APIs. This is a store "
            "rule, not a security problem.",
            steps=(
                "Ask with requestTrackingPermissionsAsync (expo-tracking-transparency) or "
                "AppTrackingTransparency before the library starts, and add "
                "NSUserTrackingUsageDescription.",
                "Or set the library to not collect the advertising id, and don't track.",
            ),
            false_alarm="The library is set up not to track (no advertising id, no sharing for "
            "ads), or the prompt is in code this scan doesn't recognise.",
            refs=(APPLE, APPLE_ATT),
        ),
    ),
    Code(
        "SF-SEC-906",
        "Android target level below Google Play's minimum",
        (PREFIX + "target_sdk",),
        sources=S,
        preset=Preset(
            why="It looks like the app's targetSdkVersion is below the level Google Play asks "
            "of new apps and app updates. Play won't take an update that targets a lower level "
            "(an extension can be requested), and an app that targets an old level is hidden "
            "from users on newer Android versions. This is a store rule, not a security "
            "problem.",
            steps=(
                "Raise targetSdkVersion to the level in the evidence or higher, and test "
                "against that Android version's behaviour changes.",
                "For Expo, set it with expo-build-properties or update to an SDK that targets it.",
            ),
            false_alarm="You don't publish to Google Play, the app is private to one "
            "organisation, an extension was granted, or it is a Wear OS, TV or Automotive app "
            "with a different minimum.",
            refs=(PLAY_TARGET,),
        ),
    ),
]
