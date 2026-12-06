// Sample for own-swift-jwt-secret (Vapor JWT 4 and 5): must be caught on the marked lines. The
// key that signs sign-in tokens written in the code.
import JWT
import Vapor

func configure(_ app: Application) throws {
    app.jwt.signers.use(.hs256(key: "secret-signing-key")) // expect: own-swift-jwt-secret
}

func configureNewer(_ app: Application) async throws {
    await app.jwt.keys.add(hmac: "another-key-in-code", digestAlgorithm: .sha256) // expect: own-swift-jwt-secret
}
