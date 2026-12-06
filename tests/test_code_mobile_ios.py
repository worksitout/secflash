"""Tests for the iOS part of the mobile checks (worker.jobs.code_mobile.ios_code, ios_rules,
ios_web): what an iOS app's own Swift and Objective-C source does, read as text. A leaky and a
careful sample project live in tests/fixtures/code_mobile (ios_leaky, ios_careful); the small
cases are written inline. Also which files count as the app's own, and that the pattern scan
stops naming the Swift the mobile check read.

Uses: worker.jobs.code_mobile, worker.jobs.code_patterns, tests.code_mobile_helpers,
core.codes. Used by: pytest.
"""

import json
from pathlib import Path

import pytest

from core.codes import resolve
from core.findings import Severity
from tests.code_mobile_helpers import FIXTURES, kinds, scan, write_repo
from worker.jobs import code_patterns, code_text
from worker.jobs.code_mobile import ios_code
from worker.jobs.code_mobile.ios_read import without_debug
from worker.jobs.code_patterns.own_text import prepare

APP = "Notebook"
XCODE = {"Notebook.xcodeproj/project.pbxproj": "// !$*UTF8*$!\n"}


def _security(res: object) -> set[tuple[str, str]]:
    return {k for k in kinds(res) if not res_store(res, k)}  # type: ignore[arg-type]


def res_store(res: object, key: tuple[str, str]) -> bool:
    return any(
        f.check_id.startswith("code.store.") and f.check_id.endswith("." + key[0])
        for f in res.findings  # type: ignore[attr-defined]
    )


def _kinds(name: str, code: str) -> set[str]:
    return {p.kind for p in ios_code.check_text(name, code)}


# --- the sample projects ----------------------------------------------------------------------


def test_the_leaky_ios_project_flags_every_kind() -> None:
    res = scan(FIXTURES / "ios_leaky")
    assert res.stack == [{"framework": "iOS", "path": "."}]
    assert _security(res) == {
        ("plain_storage", f"{APP}/AccountStore.swift"),
        ("keychain_access", f"{APP}/AccountStore.swift"),
        ("log_secrets", f"{APP}/AccountStore.swift"),
        ("tls_off", f"{APP}/SyncClient.swift"),
        ("local_sql", f"{APP}/SyncClient.swift"),
        ("weak_crypto", f"{APP}/Cipher.swift"),
        ("fixed_key", f"{APP}/Cipher.swift"),
        ("weak_random", f"{APP}/Cipher.swift"),
        ("webview_files", f"{APP}/HelpViewController.swift"),
        ("webview_script", f"{APP}/HelpViewController.swift"),
        ("deep_link", f"{APP}/AppDelegate.swift"),
        ("clipboard", f"{APP}/AppDelegate.swift"),
        ("unarchive", f"{APP}/AppDelegate.swift"),
        ("biometric_only", f"{APP}/LockScreen.swift"),
        ("plain_storage", f"{APP}/LegacyStore.m"),
        ("log_secrets", f"{APP}/LegacyStore.m"),
        ("local_sql", f"{APP}/LegacyStore.m"),
        ("weak_crypto", f"{APP}/LegacyStore.m"),
        ("fixed_key", f"{APP}/LegacyStore.m"),
        ("tls_off", f"{APP}/LegacyStore.m"),
        ("webview_files", f"{APP}/LegacyStore.m"),
    }


def test_the_careful_ios_project_flags_nothing() -> None:
    """Safe forms, a wrapper's table of Keychain classes, test and UI-test targets, a Pods
    checkout, a vendor folder, a folder with its own licence, a generated file, a file that
    opens with another project's licence, comments, strings and #if DEBUG blocks."""
    res = scan(FIXTURES / "ios_careful")
    assert res.stack == [{"framework": "iOS", "path": "."}]
    assert _security(res) == set()


def test_codes_lines_and_no_values() -> None:
    res = scan(FIXTURES / "ios_leaky")
    codes = {f.check_id.rsplit(".", 1)[-1]: resolve(f.check_id).code for f in res.findings}
    assert codes["plain_storage"] == "SF-SEC-730" and codes["log_secrets"] == "SF-SEC-745"
    assert codes["local_sql"] == "SF-SEC-747" and codes["webview_files"] == "SF-SEC-748"
    assert codes["fixed_key"] == "SF-SEC-749" and codes["webview_script"] == "SF-SEC-733"
    assert codes["keychain_access"] == "SF-SEC-785" and codes["tls_off"] == "SF-SEC-786"
    assert codes["weak_crypto"] == "SF-SEC-787" and codes["weak_random"] == "SF-SEC-788"
    assert codes["deep_link"] == "SF-SEC-789" and codes["clipboard"] == "SF-SEC-790"
    assert codes["unarchive"] == "SF-SEC-791" and codes["biometric_only"] == "SF-SEC-792"
    stored = json.dumps([f.model_dump(mode="json") for f in res.findings])
    for value in ("notebook-0123456", "k3y-k3y!", "help.example.com/start"):
        assert value not in stored  # values are never copied, only names
    legacy = next(
        f
        for f in res.findings
        if f.check_id.endswith(".weak_crypto") and f.evidence["file"].endswith(".m")
    )
    assert legacy.evidence["places"] == 2 and legacy.evidence["lines"] == [23]


def test_severity_follows_what_is_at_stake() -> None:
    res = scan(FIXTURES / "ios_leaky")
    by = {(f.check_id.rsplit(".", 1)[-1], f.evidence["file"]): f for f in res.findings}
    storage = by[("plain_storage", f"{APP}/AccountStore.swift")]
    assert storage.severity == Severity.medium and storage.evidence["places"] == 3
    assert by[("biometric_only", f"{APP}/LockScreen.swift")].severity == Severity.info
    assert by[("clipboard", f"{APP}/AppDelegate.swift")].severity == Severity.info
    assert by[("webview_script", f"{APP}/HelpViewController.swift")].severity == Severity.info
    (only,) = ios_code.check_text("A.swift", 'UserDefaults.standard.set(t, forKey: "sessionToken")')
    assert only.severity == Severity.info  # a session token: info; a password: medium


def test_the_scan_says_how_many_files_it_read() -> None:
    res = scan(FIXTURES / "ios_leaky")
    assert res.languages == {"Swift": 6, "Objective-C": 1}
    assert "read 6 Swift and 1 Objective-C files" in res.status


# --- Swift and Objective-C, case by case ------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "code", "kind"),
    [
        ("A.swift", 'UserDefaults.standard.set(pwd, forKey: "password")', "plain_storage"),
        (
            "A.swift",
            "defaults.setValue(auth.accessToken, forKey: Keys.accessToken)",
            "plain_storage",
        ),
        ("A.swift", '@AppStorage("authToken") var token = ""', "plain_storage"),
        ("A.swift", "try token.write(to: url, atomically: true, encoding: .utf8)", "plain_storage"),
        (
            "A.m",
            '[[NSUserDefaults standardUserDefaults] setValue:token forKey:@"jwt"];',
            "plain_storage",
        ),
        (
            "A.m",
            'NSDictionary *d = @{@"password": p};\n[d writeToFile:path atomically:YES];',
            "plain_storage",
        ),
        (
            "A.swift",
            "kSecAttrAccessible: kSecAttrAccessibleAlwaysThisDeviceOnly,",
            "keychain_access",
        ),
        ("A.m", "SecTrustSetExceptions(trust, SecTrustCopyExceptions(trust));", "tls_off"),
        (
            "A.swift",
            "let manager = ServerTrustManager("
            '    evaluators: ["api.example.com": DisabledTrustEvaluator()])',
            "tls_off",
        ),
        (
            "A.swift",
            'let policies = ["api.example.com": ServerTrustPolicy.disableEvaluation]',
            "tls_off",
        ),
        (
            "A.m",
            "+ (BOOL)allowsAnyHTTPSCertificateForHost:(NSString *)host { return YES; }",
            "tls_off",
        ),
        ("A.m", "policy.validatesDomainName = NO;", "tls_off"),
        (
            "A.m",
            "- (void)URLSession:(NSURLSession *)s\n"
            "    didReceiveChallenge:(NSURLAuthenticationChallenge *)c\n"
            "    completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition,\n"
            "                                NSURLCredential *))h {\n"
            "    h(NSURLSessionAuthChallengeUseCredential,\n"
            "      [NSURLCredential credentialForTrust:c.protectionSpace.serverTrust]);\n}",
            "tls_off",
        ),
        (
            "A.m",
            "CC_MD5(password.UTF8String, (CC_LONG)strlen(password.UTF8String), digest);",
            "weak_crypto",
        ),
        ("A.swift", "let pinHash = Insecure.SHA1.hash(data: Data(pin.utf8))", "weak_crypto"),
        (
            "A.m",
            "CCCrypt(kCCEncrypt, kCCAlgorithm3DES, 0, k, 24, iv, in, n, out, m, &moved);",
            "weak_crypto",
        ),
        (
            "A.swift",
            "let nonce = try AES.GCM.Nonce(data: Data([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]))",
            "fixed_key",
        ),
        (
            "A.m",
            "CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, k, 16, NULL,\n"
            "        d, n, o, m, &w);",
            "fixed_key",
        ),
        (
            "A.swift",
            'let data = try RNCryptor.encrypt(data: note, withPassword: "s3cret-pass")',
            "fixed_key",
        ),
        (
            "A.m",
            'NSString *otp = [NSString stringWithFormat:@"%06d", arc4random() % 10 + rand()];',
            "weak_random",
        ),
        ("A.swift", "func makeNonce() -> Int {\n    return Int(drand48() * 1e9)\n}", "weak_random"),
        ("A.swift", 'os_log("token %{public}@", log: .default, type: .info, token)', "log_secrets"),
        (
            "A.swift",
            'logger.debug("key \\(apiKey, privacy: .public)")\nlet logger = Logger()',
            "log_secrets",
        ),
        ("A.swift", 'import SwiftyBeaver\nlog.info("password is \\(typed)")', "log_secrets"),
        ("A.m", 'DDLogInfo(@"session token %@", sessionToken);', "log_secrets"),
        ("A.swift", 'print("credit card: " + digits)', "log_secrets"),
        (
            "A.m",
            "[db executeQuery:[NSString stringWithFormat:@\"SELECT * FROM t WHERE n LIKE '%%%@%%'\""
            ", term]];",
            "local_sql",
        ),
        (
            "A.swift",
            'try db.executeUpdate("DELETE FROM t WHERE owner = \'" + owner + "\'", values: nil)',
            "local_sql",
        ),
        (
            "A.m",
            '[prefs setValue:@YES forKey:@"allowUniversalAccessFromFileURLs"];',
            "webview_files",
        ),
        (
            "A.m",
            '[controller addScriptMessageHandler:self name:@"app"];\n'
            "[webView loadRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:address]]];",
            "webview_files",
        ),
        (
            "A.swift",
            'web.loadHTMLString("<h1>\\(title)</h1>", baseURL: URL(string: "https://example.com"))',
            "webview_script",
        ),
        (
            "A.m",
            "[web stringByEvaluatingJavaScriptFromString:[NSString stringWithFormat:@\"show('%@')\""
            ", field.text]];",
            "webview_script",
        ),
        (
            "A.swift",
            "func scene(_ scene: UIScene, openURLContexts URLContexts: Set<UIOpenURLContext>) {\n"
            "    guard let url = URLContexts.first?.url else { return }\n"
            "    let path = url.path\n"
            "    let data = FileManager.default.contents(atPath: path)\n}",
            "deep_link",
        ),
        (
            "A.swift",
            '.onOpenURL { link in\n    let q = link.query ?? ""\n'
            "    URLSession.shared.dataTask(with: URL(string: q)!).resume()\n}",
            "deep_link",
        ),
        ("A.m", "[UIPasteboard generalPasteboard].string = self.passwordField.text;", "clipboard"),
        (
            "A.swift",
            "let board = UIPasteboard.general\nboard.string = session.refreshToken",
            "clipboard",
        ),
        (
            "A.m",
            "NSData *d = [NSData dataWithContentsOfURL:[NSURL URLWithString:address]];\n"
            "id obj = [NSKeyedUnarchiver unarchiveObjectWithData:d];",
            "unarchive",
        ),
        (
            "A.m",
            '[ctx evaluatePolicy:LAPolicyDeviceOwnerAuthentication localizedReason:@"Open"\n'
            "    reply:^(BOOL ok, NSError *e) {\n"
            '    if (ok) { [self performSegueWithIdentifier:@"main" sender:nil]; }\n}];',
            "biometric_only",
        ),
        # A database the app keeps unencrypted: Core Data, Realm, YapDatabase, Couchbase Lite.
        ("A.swift", "import CoreData\nnewUser?.password = passwordTextField.text", "plain_storage"),
        (
            "A.swift",
            "let card = Card()\ncard.cvv = cvvField.text\nrealm.add(card)",
            "plain_storage",
        ),
        (
            "A.swift",
            "connection.readWrite { t in\n"
            '    t.setObject(password, forKey: "Password", inCollection: "a")\n}',
            "plain_storage",
        ),
        (
            "A.swift",
            'let p: [String: Any] = ["password": password]\ntry doc.putProperties(p)',
            "plain_storage",
        ),
        # Typed text checked against a secret written in the code.
        ("A.swift", 'if passwordTextField.text == "S3cretPass" { open() }', "shipped_secret"),
        (
            "A.swift",
            'let password = passwordTextField.text\nif password == "This1sSecret" { open() }',
            "shipped_secret",
        ),
        # PBKDF2 with few rounds, also through the caller's value.
        (
            "A.swift",
            "let rounds = 500\nCCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), pw, n, salt, m,\n"
            "    CCPBKDFAlgorithm(kCCPRFHmacAlgSHA1), UInt32(rounds), out, 16)",
            "weak_crypto",
        ),
        # The app's own AES helper handed a key written in the code.
        (
            "A.swift",
            'var encryptionKey = "myencryptionkey"\nlet k = encryptionKey.data(using: .utf8)\n'
            "let e = data.aes(operation: kCCEncrypt, keyData: k!)",
            "fixed_key",
        ),
        # A short secret word inside a camelCase name.
        ("A.swift", 'NSLog("cvv: %@", cvvTextField.text ?? "")', "log_secrets"),
    ],
)
def test_each_rule_catches_its_case(name: str, code: str, kind: str) -> None:
    assert kind in _kinds(name, code)


@pytest.mark.parametrize(
    ("name", "code"),
    [
        ("A.swift", 'UserDefaults.standard.set(true, forKey: "rememberPassword")'),
        ("A.swift", 'UserDefaults.standard.set(token, forKey: "apnsDeviceToken")'),
        ("A.swift", "UserDefaults.standard.set(data, forKey: serverChangeTokenKey)"),
        ("A.swift", 'UserDefaults.standard.set(hint, forKey: "passwordHint")'),
        ("A.swift", 'cache.set(token, forKey: "token")'),  # not UserDefaults
        ("A.swift", 'request.setValue("Bearer \\(token)", forHTTPHeaderField: "Authorization")'),
        ("A.swift", "try token.write(to: url, options: .completeFileProtection)"),
        ("A.swift", "kSecAttrAccessible: kSecAttrAccessibleWhenUnlocked,"),
        ("A.swift", 'let s = "kSecAttrAccessibleAlways"  // only a string'),
        (
            "A.swift",
            'let m = ServerTrustManager(evaluators: ["localhost": DisabledTrustEvaluator()])',
        ),
        ("A.m", "policy.validatesDomainName = YES;"),
        ("A.m", "SecTrustSetExceptions(trust, savedExceptions);"),
        ("A.swift", "let digest = Insecure.MD5.hash(data: fileData)"),
        ("A.swift", "let digest = SHA256.hash(data: Data(password.utf8))"),
        (
            "A.m",
            "CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, key.bytes, 16, iv.bytes,\n"
            "        d, n, o, m, &w);",
        ),
        ("A.swift", "let key = SymmetricKey(data: keychainData)"),
        ("A.swift", "let data = try RNCryptor.encrypt(data: note, withPassword: password)"),
        ("A.swift", "let jitter = Double(rand() % 100)"),
        ("A.swift", "let token = UUID().uuidString"),
        ("A.swift", "let pin = Int.random(in: 1000...9999)"),
        ("A.m", "NSUInteger code = arc4random_uniform(999999);"),
        (
            "A.swift",
            'logger.info("token \\(token)")\nlet logger = Logger(subsystem: "a", category: "b")',
        ),
        ("A.swift", 'os_log("token %@", token)'),
        ("A.swift", 'log.info("password \\(typed)")'),  # an unknown logger: not decided
        ("A.swift", 'print("password has \\(password.count) characters")'),
        ("A.swift", 'print("wrong password")'),
        ("A.m", 'NSLog(@"password field is %@", passwordField.hidden ? @"hidden" : @"shown");'),
        ("A.swift", "#if DEBUG\nprint(password)\n#endif"),
        ("A.swift", "// NSLog(password)\n/* print(token) */"),
        ("A.swift", 'sqlite3_exec(db, "SELECT * FROM t WHERE id = \\(rowID)", nil, nil, nil)'),
        ("A.swift", 'sqlite3_exec(db, "SELECT * FROM \\(tableName) WHERE a = ?", nil, nil, nil)'),
        ("A.m", '[db executeQuery:@"SELECT * FROM t WHERE owner = ?", owner];'),
        ("A.m", '[db executeQueryWithFormat:@"SELECT * FROM t WHERE owner = %@", owner];'),
        ("A.m", '[prefs setValue:@NO forKey:@"allowFileAccessFromFileURLs"];'),
        (
            "A.swift",
            'controller.add(self, name: "app")\n'
            'web.loadFileURL(Bundle.main.url(forResource: "a", withExtension: "html")!,\n'
            "    allowingReadAccessTo: dir)",
        ),
        ("A.swift", "web.loadHTMLString(html, baseURL: Bundle.main.bundleURL)"),
        ("A.swift", 'web.loadHTMLString("<p>\\(title)</p>", baseURL: Bundle.main.bundleURL)'),
        ("A.swift", "web.evaluateJavaScript(\"select('\\(itemID)')\")"),  # not from outside
        (
            "A.swift",
            "func application(_ app: UIApplication, open url: URL,\n"
            "                 options: [UIApplication.OpenURLOptionsKey: Any]) -> Bool {\n"
            '    let q = url.query ?? ""\n'
            '    guard let t = URL(string: q), t.host == "example.com" else { return false }\n'
            "    web.load(URLRequest(url: t))\n    return true\n}",
        ),
        (
            "A.swift",
            "func application(_ app: UIApplication, open url: URL,\n"
            "                 options: [UIApplication.OpenURLOptionsKey: Any]) -> Bool {\n"
            "    return router.handle(url)\n}",
        ),
        ("A.swift", "UIPasteboard.general.string = shareLink"),
        ("A.swift", 'let s = UIPasteboard.general.string ?? ""  // reading is fine'),
        (
            "A.swift",
            "let o = try NSKeyedUnarchiver.unarchivedObject(ofClass: Note.self, from: data)",
        ),
        ("A.swift", "let o = NSKeyedUnarchiver.unarchiveObject(withFile: localPath)"),
        (
            "A.swift",
            'context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "Open") {\n'
            "    ok, _ in\n"
            "    if ok { self.token = self.vault.readToken() }\n}",
        ),
        ("A.py", 'UserDefaults.standard.set(password, forKey: "password")'),  # not Swift
        # Database records without a secret, an encrypted Realm, a push token.
        ("A.swift", "import CoreData\nnewUser?.email = emailTextField.text"),
        (
            "A.swift",
            "let c = Realm.Configuration(encryptionKey: key)\n"
            "note.password = typed\nrealm.add(note)",
        ),
        ("A.swift", "import CoreData\ndevice.pushToken = token"),
        ("A.swift", "import CoreData\nuser.password = nil"),
        # A typed name compared with a short or non-secret text.
        ("A.swift", 'if nameTextField.text == "Untitled note" { reset() }'),
        ("A.swift", 'if passwordTextField.text == "" { warn() }'),
        # PBKDF2 with enough rounds.
        (
            "A.swift",
            "CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), pw, n, salt, m,\n"
            "    CCPBKDFAlgorithm(kCCPRFHmacAlgSHA256), 600000, out, 32)",
        ),
        ("A.swift", "let e = data.aes(operation: kCCEncrypt, keyData: keychainKey)"),
        ("A.swift", 'print("spinner shown: \\(spinnerVisible)")'),  # spin, not pin
        ("A.swift", 'print("Push token registered (\\(token))")'),  # signs nobody in
    ],
)
def test_each_rule_leaves_the_careful_case_alone(name: str, code: str) -> None:
    assert ios_code.check_text(name, code) == []


def test_debug_blocks_are_blanked_and_their_else_is_kept() -> None:
    text = (
        "#if DEBUG\nA\n#else\nB\n#endif\n#ifndef DEBUG\nC\n#else\nD\n#endif\n"
        "#if os(iOS)\nE\n#endif\n"
    )
    out = without_debug(text).splitlines()
    assert out[1].strip() == "" and out[3] == "B" and out[6] == "C" and out[8].strip() == ""
    assert out[11] == "E" and len(without_debug(text)) == len(text)


def test_swift_strings_keep_what_they_interpolate() -> None:
    clean, bare = prepare('let a = "x \\(name) \\(d["k"])" // print(token)\n', "swift")
    assert "print" not in clean and "\\(name)" in bare and '"k"' not in bare.replace('d["k"]', "")


# --- which files are the app's own ------------------------------------------------------------


def test_a_swift_package_alone_is_not_an_app(tmp_path: Path) -> None:
    """A Package.swift is a library or a server (Vapor): no mobile project, nothing read."""
    root = write_repo(
        tmp_path,
        {
            "Package.swift": "// swift-tools-version:5.9\nimport PackageDescription\n",
            "Sources/App/routes.swift": 'UserDefaults.standard.set(password, forKey: "password")\n',
        },
    )
    res = scan(root)
    assert res.stack == [] and res.findings == [] and res.languages == {}


def test_a_podfile_for_ios_marks_an_app_and_matlab_files_elsewhere_are_not_read(
    tmp_path: Path,
) -> None:
    root = write_repo(
        tmp_path,
        {
            "app/Podfile": "platform :ios, '15.0'\ntarget 'App' do\nend\n",
            "app/App/Store.m": (
                '[[NSUserDefaults standardUserDefaults] setObject:p forKey:@"password"];\n'
            ),
            "analysis/fit.m": "function y = fit(x)\n  y = rand() * x;\nend\n",
        },
    )
    res = scan(root)
    assert res.stack == [{"framework": "iOS", "path": "app"}]
    assert _security(res) == {("plain_storage", "app/App/Store.m")}
    assert res.languages == {"Objective-C": 1}


def test_the_ios_folder_of_a_react_native_app_is_read(tmp_path: Path) -> None:
    root = write_repo(
        tmp_path,
        {
            "package.json": '{"dependencies": {"react-native": "0.74.0"}}',
            "ios/App/AppDelegate.swift": 'NSLog("token %@", authToken)\n',
            **{f"ios/{k}": v for k, v in XCODE.items()},
        },
    )
    assert ("log_secrets", "ios/App/AppDelegate.swift") in _security(scan(root))


# --- the pattern scan stops naming what the mobile check read --------------------------------


def test_swift_is_not_named_as_not_looked_at(tmp_path: Path) -> None:
    """The pattern scan reads Swift itself now (Opengrep for Vapor and Hummingbird, our own line
    rules): an app's Swift and a server's are both read, and what the mobile check read too
    takes nothing away."""
    app = {f"App/View{i}.swift": "import UIKit\n" for i in range(6)}
    root = write_repo(
        tmp_path / "app", {**XCODE, **app, "App/Bridge.h": "#import <UIKit/UIKit.h>\n"}
    )
    patterns = code_patterns.scan(root, "me/app", "abc", [], [], tmp_path)
    assert patterns.stats["uncovered"] == {} and patterns.stats["files"]["swift"] == 6
    mobile = scan(root)
    assert mobile.languages == {"Swift": 6, "Objective-C": 1, "C/C++": 1}
    patterns.read_elsewhere(mobile.languages)
    assert patterns.stats["uncovered"] == {} and code_patterns.NOT_CHECKED not in patterns.scanners
    server = write_repo(
        tmp_path / "server", {f"Sources/App/R{i}.swift": "import Vapor\n" for i in range(5)}
    )
    alone = code_patterns.scan(server, "me/srv", "abc", [], [], tmp_path)
    assert alone.stats["uncovered"] == {} and alone.stats["files"]["swift"] == 5


def test_the_text_readers_hand_on_the_languages_read() -> None:
    out = code_text.read(FIXTURES / "ios_leaky", "me/app", "abc", [], [])
    assert out.languages == {"Swift": 6, "Objective-C": 1}
    assert "read 6 Swift and 1 Objective-C files" in out.scanners["mobile app"]
