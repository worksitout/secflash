// Sample: a UI-test target. Written for SecFlash's tests.
import XCTest

final class SignInUITests: XCTestCase {
    func testSignIn(password: String) {
        print("typing password \(password)")
        UIPasteboard.general.string = password
    }
}
