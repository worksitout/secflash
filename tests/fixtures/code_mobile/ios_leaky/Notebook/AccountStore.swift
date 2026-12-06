// Sample for the iOS rules: a sign-in kept in UserDefaults and a plain file, a Keychain item
// readable while locked, secrets in the log. Written for SecFlash's tests.
import Foundation
import Security

final class AccountStore {
    let defaults = UserDefaults.standard

    func remember(user: String, password: String, refreshToken: String) {
        defaults.set(user, forKey: "lastUser")
        defaults.set(refreshToken, forKey: "refreshToken")
        UserDefaults.standard.set(password, forKey: "accountPassword")
        var record: [String: String] = [:]
        record["password"] = password
        (record as NSDictionary).write(toFile: backupPath(), atomically: true)
        NSLog("stored password %@", password)
        print("refresh: \(refreshToken)")
    }

    func saveKey(_ data: Data) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccessible as String: kSecAttrAccessibleAlways,
            kSecValueData as String: data,
        ]
        SecItemAdd(query as CFDictionary, nil)
    }

    private func backupPath() -> String { NSTemporaryDirectory() + "account.plist" }
}
