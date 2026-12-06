// Sample for sf-swift-xss: must not be caught. Plain text and JSON answers, a Leaf view (which
// escapes what it prints), a number in HTML, and fixed HTML.
import Leaf
import Vapor

func routes(_ app: Application) throws {
    app.get("hello") { req -> String in
        let name = req.query["name"] ?? "guest"
        return "Hello \(name)"
    }

    app.get("profile") { req async throws -> View in
        let name = req.query["name"] ?? ""
        return try await req.view.render("profile", ["name": name])
    }

    app.get("count") { req -> Response in
        let n = Int(req.query["n"] ?? "0") ?? 0
        return Response(status: .ok, headers: ["Content-Type": "text/html"], body: .init(string: "<p>\(n) items</p>"))
    }

    app.get("echo") { req -> Response in
        let text = req.query["text"] ?? ""
        return Response(status: .ok, headers: ["Content-Type": "text/plain"], body: .init(string: text))
    }

    app.get("about") { req -> Response in
        return Response(status: .ok, headers: ["Content-Type": "text/html"], body: .init(string: "<h1>About</h1>"))
    }
}
