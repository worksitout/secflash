// Sample for own-swift-pwhash (Vapor, CryptoKit): must be caught on the marked line. A password
// stored as its MD5.
import Crypto
import Vapor

func passwordDigest(password: String) -> String {
    let digest = Insecure.MD5.hash(data: Data(password.utf8)) // expect: own-swift-pwhash
    return digest.map { String(format: "%02x", $0) }.joined()
}
