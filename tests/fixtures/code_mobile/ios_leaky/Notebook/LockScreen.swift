// Sample for the iOS rules: Face ID that only flips a flag. Written for SecFlash's tests.
import LocalAuthentication
import UIKit

final class LockScreen: UIViewController {
    var isUnlocked = false

    func unlock() {
        let context = LAContext()
        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Open your notes") { ok, _ in
            if ok {
                self.isUnlocked = true
            }
        }
    }
}
