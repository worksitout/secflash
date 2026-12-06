// Sample for own-swift-jwt-secret: must not be caught. The key read from the environment.
import JWT
import Vapor

func configure(_ app: Application) throws {
    guard let key = Environment.get("JWT_SECRET") else { fatalError("JWT_SECRET is not set") }
    app.jwt.signers.use(.hs256(key: key))
}
