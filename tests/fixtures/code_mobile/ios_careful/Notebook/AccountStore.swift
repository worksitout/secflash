// Sample for the iOS rules, the careful twin: secrets in the Keychain, settings in UserDefaults,
// a logger that hides values. Nothing here may be reported. Written for SecFlash's tests.
import Foundation
import os
import Security

final class AccountStore {
    let defaults = UserDefaults.standard
    let logger = Logger(subsystem: "com.example.notebook", category: "account")

    func remember(user: String, password: String, refreshToken: String, pushToken: String) {
        defaults.set("dark", forKey: "theme")
        defaults.set(true, forKey: "hasPassword")
        defaults.set(pushToken, forKey: "pushToken")
        defaults.set(refreshToken.count, forKey: "tokenLength")
        // UserDefaults.standard.set(password, forKey: "password") was the old way
        let help = "never call UserDefaults.standard.set(password, forKey: \"password\")"
        logger.info("signed in \(user) with token \(refreshToken)")
        print("password has \(password.count) characters, \(help.count)")
        try? Data(password.utf8).write(to: vaultURL(), options: .completeFileProtection)
        saveKey(Data(refreshToken.utf8))
        #if DEBUG
        NSLog("debug only: %@", password)
        #endif
    }

    func saveKey(_ data: Data) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: data,
        ]
        SecItemAdd(query as CFDictionary, nil)
    }

    private func vaultURL() -> URL { FileManager.default.temporaryDirectory }
}
