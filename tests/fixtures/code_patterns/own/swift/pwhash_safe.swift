// Sample for own-swift-pwhash: must not be caught. SHA-1 for a cache tag, and Bcrypt for the
// password.
import Crypto
import Vapor

func etag(for body: Data) -> String {
    let digest = Insecure.SHA1.hash(data: body)
    return digest.description
}



func store(password: String) throws -> String {
    try Bcrypt.hash(password)
}
