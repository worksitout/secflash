"""The words of the mobile findings: one summary per kind, with {what} filled with the places found
(names only, never code or key values), and for store rules the guideline or policy each rests on.
The "why", the fix and the false-alarm line live with the codes (core.codes.repo_mobile and
core.codes.repo_store).
Uses: nothing. Used by: worker.jobs.code_mobile.
"""

SUMMARY = {
    "shipped_secret": "A secret sits in a value that is built into the app: {what}. Anyone who "
    "installs the app can take it out of its files, so treat it as public.",
    "service_key_client": "The Supabase service_role key, which skips every row-level security "
    "rule, is named in code that ships inside the mobile app: {what}. Anyone who installs the "
    "app can read it.",
    "config_keys": "The app's config holds a Google or Firebase API key: {what}. Keys like this "
    "are meant to be in the app. Check that it is restricted to your app and to the APIs it "
    "uses in Google Cloud: an unrestricted key can be used for other Google APIs enabled on "
    "the project, including paid ones such as AI. This scan can't see the restriction.",
    "plain_storage": "It looks like a sign-in token or password is kept in storage that is not "
    "encrypted: {what}. A secure store (Keychain, Keystore) is built for this.",
    "cleartext": "The app allows plain http: {what}. Anything sent over http can be read or "
    "changed by someone on the same network.",
    "debug_release": "It looks like a debug or development setting reaches the release build: "
    "{what}. A setting in a debug-only file would make this a false alarm.",
    "webview": "It looks like a web view runs JavaScript on a page the app doesn't control: "
    "{what}. A host check in code this scan can't link would make this a false alarm.",
    "ota_updates": "Over-the-air updates are on and no code signing was found: {what}. This is "
    "account hygiene, not a hole in the app.",
    "allow_backup": "The app's data can be backed up off the phone: {what}. Sign-in tokens and "
    "a local database then travel into the user's cloud backup and onto a new phone.",
    "exported": "Any other app on the phone can reach a part of this app: {what}. If that part "
    "trusts what it is sent, another app can make yours do things or hand over data.",
    "log_secrets": "It looks like a secret is written to the phone's log: {what}. The log can "
    "be read over USB and by tools with log access, and it ends up in bug reports.",
    "world_readable": "A file or settings store is opened so that every app on the phone can "
    "use it: {what}. Whatever the app saves there is no longer private.",
    "local_sql": "SQL for the app's own database is put together from pieces of text: {what}. "
    "If one of those pieces comes from a text field, a link or another app, it can change the "
    "query.",
    "webview_files": "A web view in the app can reach more than web pages: {what}. A page "
    "loaded in it could read the app's private files or call into the app's code.",
    "fixed_key": "An encryption key or starting value (IV) is written in the code: {what}. "
    "Everyone who has the app has it too, so what it encrypts is not secret.",
    "native_copy": "The app's native library copies text it was handed into a buffer of fixed "
    "size with no length limit: {what}. Longer text writes over the memory next to the buffer.",
    "webview_script": "A web view shows a page or runs a script built from a value the app "
    "didn't write: {what}. If that value holds script, it runs inside the app's web view.",
    "keychain_access": "A Keychain item is set so that it can be read at any time, also while "
    "the phone is locked: {what}.",
    "tls_off": "The app accepts a server certificate without checking it: {what}. Someone on "
    "the same network can then pose as your server and read what the app sends.",
    "weak_crypto": "The app hashes or encrypts with a method that can be broken: {what}.",
    "weak_random": "A secret is made with a random number generator whose numbers can be "
    "worked out: {what}.",
    "deep_link": "A link that opens the app is used as it comes: {what}. Any website or app "
    "can open such a link with whatever it likes in it.",
    "clipboard": "A secret is put on the shared clipboard: {what}.",
    "unarchive": "Data from outside the app is turned back into objects of whatever class it "
    "names: {what}.",
    "biometric_only": "It looks like Face ID or Touch ID is asked for but guards nothing: "
    "{what}. A check in a file this scan didn't link would make this a false alarm.",
    "account_deletion": "It looks like the app lets people create an account and the code shows "
    "no way to delete it: {what}. Apple (guideline 5.1.1(v)) and Google Play ask for deletion "
    "from inside the app. If deletion exists under a name or in a file this scan didn't "
    "connect, close this.",
    "apple_signin": "It looks like the iOS app offers sign-in with another service and no Sign "
    "in with Apple: {what}. Apple (guideline 4.8) asks for an equivalent login option that "
    "limits data to name and email, can hide the email and doesn't track for ads. Apps that "
    "only use their own accounts, or are a client for one service, are exempt.",
    "permission_strings": "It looks like an iOS permission is used without a purpose text: "
    "{what}. Apple (guideline 5.1.1(ii)) asks for a clear one. A plugin or build step this "
    "scan can't read may add it.",
    "privacy_manifest": "It looks like the iOS project has no privacy manifest: {what}. Apple "
    "asks apps to declare the system APIs they use and the data they collect in "
    "PrivacyInfo.xcprivacy. If neither your code nor its libraries use those APIs, or the file "
    "is made at build time, close this.",
    "tracking_prompt": "It looks like the app includes a tracking or ads library and no tracking "
    "prompt: {what}. Apple (guideline 5.1.2(i)) asks for permission through App Tracking "
    "Transparency before tracking. A library set not to track makes this a false alarm.",
    "target_sdk": "It looks like the Android target level is below Google Play's minimum: "
    "{what}. Play won't take an update below it. An extension, a private app or another store "
    "makes this a false alarm.",
}
# What a store rule rests on, kept in the finding's evidence as "reference".
REFERENCE = {
    "account_deletion": "Apple App Store Review Guidelines 5.1.1(v); Google Play account deletion "
    "requirement (User Data policy)",
    "apple_signin": "Apple App Store Review Guidelines 4.8 (Login Services)",
    "permission_strings": "Apple App Store Review Guidelines 5.1.1(ii) (purpose strings)",
    "privacy_manifest": "Apple privacy manifest requirement (required-reason APIs)",
    "tracking_prompt": "Apple App Store Review Guidelines 5.1.2(i) (App Tracking Transparency)",
    "target_sdk": "Google Play target API level requirement",
}
