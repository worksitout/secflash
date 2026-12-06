// Sample for own-swift-cors: must not be caught. The app's own site with cookies, and every
// site without them.
import Vapor

func configure(_ app: Application) throws {
    let site = CORSMiddleware(configuration: CORSMiddleware.Configuration(
        allowedOrigin: .custom("https://app.example.com"),
        allowedMethods: [.GET, .POST],
        allowedHeaders: [.accept, .contentType],
        allowCredentials: true
    ))
    let open = CORSMiddleware(configuration: CORSMiddleware.Configuration(
        allowedOrigin: .all,
        allowedMethods: [.GET],
        allowedHeaders: [.accept]
    ))
    app.middleware.use(site)
    app.middleware.use(open)
}
