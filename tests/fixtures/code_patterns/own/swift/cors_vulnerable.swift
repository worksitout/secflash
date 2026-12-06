// Sample for own-swift-cors (Vapor): must be caught on the marked line. Any site that asks is
// allowed, with the visitor's cookies.
import Vapor

func configure(_ app: Application) throws {
    let cors = CORSMiddleware(configuration: CORSMiddleware.Configuration( // expect: own-swift-cors
        allowedOrigin: .originBased,
        allowedMethods: [.GET, .POST],
        allowedHeaders: [.accept, .authorization, .contentType],
        allowCredentials: true
    ))
    app.middleware.use(cors, at: .beginning)
}
