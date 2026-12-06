// Sample: a test target. Its leaks are test data and must not be read. Written for SecFlash's tests.
import XCTest

final class AccountStoreTests: XCTestCase {
    func testRemember() {
        UserDefaults.standard.set("hunter2", forKey: "password")
        NSLog("password %@", password)
    }
}
