// Sample for the iOS rules: a password hashed with MD5, a key written in the code, a reset code
// made with rand(). Written for SecFlash's tests.
import CryptoKit
import Foundation

enum Cipher {
    static let sharedSecret = "notebook-0123456"

    static func fingerprint(password: String) -> String {
        Insecure.MD5.hash(data: Data(password.utf8)).description
    }

    static func seal(_ note: Data) throws -> Data? {
        let key = SymmetricKey(data: Data(sharedSecret.utf8))
        return try AES.GCM.seal(note, using: key).combined
    }

    static func makeResetCode() -> String {
        let resetCode = String(rand() % 1_000_000)
        return resetCode
    }
}
