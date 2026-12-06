// Sample for the iOS rules, the careful twin: SHA-256, MD5 only for a cache name, a key made at
// run time, secure random numbers. Written for SecFlash's tests.
import CryptoKit
import Foundation
import Security

enum Cipher {
    static func fingerprint(password: String) -> String {
        SHA256.hash(data: Data(password.utf8)).description
    }

    static func cacheName(for address: String) -> String {
        Insecure.MD5.hash(data: Data(address.utf8)).description
    }

    static func seal(_ note: Data) throws -> Data? {
        let key = SymmetricKey(size: .bits256)
        return try AES.GCM.seal(note, using: key).combined
    }

    static func makeResetCode() -> String {
        var bytes = [UInt8](repeating: 0, count: 16)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        let resetCode = String(Int.random(in: 0..<1_000_000))
        let sessionToken = UUID().uuidString + String(arc4random_uniform(100))
        let delay = Double(rand() % 5)
        return resetCode + sessionToken + String(delay) + bytes.description
    }
}
