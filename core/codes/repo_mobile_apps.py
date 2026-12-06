"""SF-SEC codes 785 to 792 (in the 700 "Code" subgroup) for weaknesses in a mobile app's own
source that the Android codes (743 to 749) have no code for, first read in iOS Swift and
Objective-C (worker.jobs.code_mobile.ios_rules and ios_web): a Keychain item readable while
the phone is locked, a certificate check switched off, weak hashing or encryption, guessable
random numbers for a secret, a link into the app used without a check, a secret on the
clipboard, saved objects read back without type checks, and a Face ID check that unlocks
nothing. The words are ours, written for someone who doesn't write code.
Uses: core.codes.model. Used by: core.codes, worker.jobs.code_mobile.
"""

from core.codes.model import Code, Preset, Snippet

PREFIX = "code.mobile."
S = ("code_scan",)
APPLE = "https://developer.apple.com/documentation/"
OWASP_MASVS = ("OWASP MASVS", "https://mas.owasp.org/MASVS/")

REPO_MOBILE_APPS: list[Code] = [
    Code(
        "SF-SEC-785",
        "Keychain item readable while the phone is locked",
        (PREFIX + "keychain_access",),
        sources=S,
        preset=Preset(
            why="The Keychain is the right place for secrets, but each item says when it can be "
            "read. This one says always, even while the phone is locked, so someone holding a "
            "locked phone can get at it. Apple has retired these two settings.",
            steps=(
                "Use kSecAttrAccessibleWhenUnlockedThisDeviceOnly for sign-in secrets, or "
                "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly when the app must read them "
                "in the background.",
                "Save the item again with the new setting: an existing item keeps the old one.",
            ),
            snippet=Snippet(
                "Swift",
                "kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly",
            ),
            false_alarm="The item holds nothing secret.",
            refs=(
                (
                    "Apple: Restricting keychain item accessibility",
                    APPLE + "security/restricting-keychain-item-accessibility",
                ),
                OWASP_MASVS,
            ),
        ),
        owasp=("A04",),
        cwe=(922,),
    ),
    Code(
        "SF-SEC-786",
        "App accepts any server certificate",
        (PREFIX + "tls_off",),
        sources=S,
        preset=Preset(
            why="The certificate is how the app knows it is talking to your server. This code "
            "accepts any certificate, so anyone on the same network (a cafe's wifi, a hostile "
            "hotspot) can pose as your server and read or change everything the app sends, "
            "sign-in included.",
            steps=(
                "Remove the code that accepts the certificate and let the system check it.",
                "If you pin your own certificate, compare it and evaluate the trust "
                "(SecTrustEvaluateWithError) before you answer with a credential.",
                "For a test server with a self-signed certificate, keep the exception in debug "
                "builds only.",
            ),
            snippet=Snippet(
                "Swift",
                "completionHandler(.performDefaultHandling, nil)  // let the system check it",
            ),
            false_alarm="The code only runs against a local test server in a debug build.",
            refs=(
                (
                    "Apple: Performing manual server trust authentication",
                    APPLE + "foundation/performing-manual-server-trust-authentication",
                ),
                OWASP_MASVS,
            ),
        ),
        owasp=("A04",),
        cwe=(295,),
    ),
    Code(
        "SF-SEC-787",
        "Weak hashing or encryption in the app",
        (PREFIX + "weak_crypto",),
        sources=S,
        preset=Preset(
            why="MD5 and SHA-1 are fast and broken: a password or token hashed with them can be "
            "cracked quickly. DES, 3DES and RC4 can be broken, and ECB mode encrypts the same "
            "piece of data the same way every time, so patterns show through.",
            steps=(
                "Don't hash passwords in the app. Send them over https and let the server hash "
                "them with bcrypt or Argon2.",
                "For a checksum use SHA-256 (CryptoKit's SHA256).",
                "Encrypt with AES-GCM or ChaChaPoly from CryptoKit, with a key from the Keychain.",
            ),
            snippet=Snippet("Swift", "let sealed = try AES.GCM.seal(data, using: key)"),
            false_alarm="The hash only makes a cache key or a file name, not anything secret.",
            refs=(("Apple: CryptoKit Insecure", APPLE + "cryptokit/insecure"), OWASP_MASVS),
        ),
        owasp=("A04",),
        cwe=(327,),
    ),
    Code(
        "SF-SEC-788",
        "Guessable random numbers for a secret in the app",
        (PREFIX + "weak_random",),
        sources=S,
        preset=Preset(
            why="rand(), random() and drand48() are made for games and test data. Their numbers "
            "follow a pattern that can be worked out, often from the time the app started. "
            "Here they make a token, a key or a code, which someone can then guess.",
            steps=(
                "Make secrets with SecRandomCopyBytes, or with Swift's own random functions "
                "(Int.random(in:), UUID()), which use the system's secure generator.",
                "Replace any secret the old code made.",
            ),
            snippet=Snippet(
                "Swift",
                "var bytes = [UInt8](repeating: 0, count: 32)\n"
                "_ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)",
            ),
            false_alarm="The value is not a secret: a colour, a delay, a sample row.",
            refs=(
                ("Apple: SecRandomCopyBytes", APPLE + "security/secrandomcopybytes(_:_:_:)"),
                OWASP_MASVS,
            ),
        ),
        owasp=("A04",),
        cwe=(338,),
    ),
    Code(
        "SF-SEC-789",
        "Link into the app used without a check",
        (PREFIX + "deep_link",),
        sources=S,
        preset=Preset(
            why="Any website or app can open a link to your app's address scheme, with whatever "
            "it likes in the link. Here a part of that link goes straight into a web view, a "
            "network request or a file path. A crafted link can then load an attacker's page "
            "inside your app or make it fetch or open what the attacker picks.",
            steps=(
                "Treat everything in the link as untrusted input.",
                "Check the address the link carries against a list of hosts you trust before "
                "you load or fetch it, and refuse paths that leave the folder you expect.",
                "Prefer universal links (https links tied to your domain) for anything that "
                "signs in or pays.",
            ),
            snippet=Snippet(
                "Swift",
                'guard let target = URL(string: value), target.host == "app.example.com"\n'
                "else { return false }",
            ),
            false_alarm="The value is checked in code this scan didn't link to the handler.",
            refs=(
                (
                    "Apple: Defining a custom URL scheme for your app",
                    APPLE + "xcode/defining-a-custom-url-scheme-for-your-app",
                ),
                OWASP_MASVS,
            ),
        ),
        owasp=("A05",),
        cwe=(939,),
    ),
    Code(
        "SF-SEC-790",
        "Secret copied to the clipboard",
        (PREFIX + "clipboard",),
        sources=S,
        preset=Preset(
            why="The general clipboard is shared: other apps can read it, and with Universal "
            "Clipboard it reaches the user's other Apple devices. A password or token copied "
            "there stays until something else replaces it.",
            steps=(
                "Don't copy secrets to the clipboard.",
                "If the user must copy one, set it local to the device and give it an expiry "
                "date (setItems(_:options:) with .localOnly and .expirationDate).",
            ),
            snippet=Snippet(
                "Swift",
                "UIPasteboard.general.setItems([[UTType.plainText.identifier: code]],\n"
                "    options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(60)])",
            ),
            false_alarm="The value is meant to be shared, such as an invite code.",
            refs=(("Apple: UIPasteboard", APPLE + "uikit/uipasteboard"), OWASP_MASVS),
        ),
        owasp=("A04",),
        cwe=(200,),
    ),
    Code(
        "SF-SEC-791",
        "Saved objects read back without type checks",
        (PREFIX + "unarchive",),
        sources=S,
        preset=Preset(
            why="NSKeyedUnarchiver can turn data back into objects of any class it names. "
            "These calls read data that came from the network or the clipboard and let that "
            "data choose the classes, which can make the app run code paths an attacker "
            "picks. Apple retired these calls for that reason.",
            steps=(
                "Use unarchivedObject(ofClass:from:) or unarchivedObject(ofClasses:from:) with "
                "the classes you expect, which needs NSSecureCoding.",
                "For data from a server, prefer Codable with JSONDecoder.",
            ),
            snippet=Snippet(
                "Swift",
                "let note = try NSKeyedUnarchiver.unarchivedObject(ofClass: Note.self, from: data)",
            ),
            false_alarm="The data only ever comes from the app's own files.",
            refs=(("Apple: NSSecureCoding", APPLE + "foundation/nssecurecoding"), OWASP_MASVS),
        ),
        owasp=("A08",),
        cwe=(502,),
    ),
    Code(
        "SF-SEC-792",
        "Face ID or Touch ID check that unlocks nothing",
        (PREFIX + "biometric_only",),
        sources=S,
        preset=Preset(
            why="It looks like the app asks for Face ID or Touch ID and, on a yes, only flips a "
            "flag or opens a screen. On a jailbroken phone that yes can be faked, and the "
            "data behind the screen was never locked. When the check guards a Keychain item, "
            "the secret itself stays locked until the face or finger matches.",
            steps=(
                "Keep the secret in the Keychain with an access control that needs biometry "
                "(SecAccessControlCreateWithFlags with .biometryCurrentSet).",
                "Read it after the prompt and use it to sign in or decrypt, so a faked yes "
                "gets nothing.",
            ),
            false_alarm="The prompt only hides the screen for convenience and nothing behind it "
            "is secret.",
            refs=(
                (
                    "Apple: Accessing keychain items with Face ID or Touch ID",
                    APPLE + "localauthentication/accessing-keychain-items-with-face-id-or-touch-id",
                ),
                OWASP_MASVS,
            ),
        ),
        owasp=("A07",),
        cwe=(287,),
    ),
]
