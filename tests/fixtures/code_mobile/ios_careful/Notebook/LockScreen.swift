// Sample for the iOS rules, the careful twin: Face ID that unlocks a Keychain item. Written for
// SecFlash's tests.
import LocalAuthentication
import Security
import UIKit

final class LockScreen: UIViewController {
    var isUnlocked = false

    func unlock() {
        let context = LAContext()
        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Open your notes") { ok, _ in
            if ok {
                let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                            kSecUseAuthenticationContext as String: context]
                self.isUnlocked = SecItemCopyMatching(query as CFDictionary, nil) == errSecSuccess
            }
        }
    }
}
