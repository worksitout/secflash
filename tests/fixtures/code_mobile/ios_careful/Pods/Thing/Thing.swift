// Sample: a CocoaPods checkout, someone else's code. Written for SecFlash's tests.
import Foundation

func thing(password: String) {
    UserDefaults.standard.set(password, forKey: "password")
}
