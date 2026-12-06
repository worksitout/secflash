// Sample for sf-swift-xss (Vapor, Hummingbird): must be caught on the marked lines. A response
// sent as HTML with request data in its body.
import Hummingbird
import Vapor

func routes(_ app: Application) throws {
    app.get("hello") { req -> Response in
        let name = req.query["name"] ?? "guest"
        let html = "<h1>Hello \(name)</h1>"
        return Response(status: .ok, headers: ["Content-Type": "text/html"], body: .init(string: html)) // expect: sf-swift-xss
    }

    app.get("search") { req -> Response in
        let q = req.query["q"] ?? ""
        var headers = HTTPHeaders()
        headers.contentType = .html
        return Response(status: .ok, headers: headers, body: .init(string: "<p>No results for " + q + "</p>")) // expect: sf-swift-xss
    }
}

func addRoutes(router: Router<BasicRequestContext>) {
    router.get("/greet") { request, context -> Response in
        let who = request.uri.queryParameters["who"].map(String.init) ?? ""
        return Response(status: .ok, headers: [.contentType: "text/html; charset=utf-8"], body: .init(byteBuffer: ByteBuffer(string: "<b>\(who)</b>"))) // expect: sf-swift-xss
    }
}
