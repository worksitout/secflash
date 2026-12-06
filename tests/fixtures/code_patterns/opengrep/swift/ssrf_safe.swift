// Sample for sf-swift-ssrf: must not be caught. A host picked from the app's own list, a number
// in a fixed address, and the request's value sent as a query parameter of a fixed address.
import Foundation
import Vapor

let partners = ["api.partner-one.example", "api.partner-two.example"]

func routes(_ app: Application) throws {
    app.get("partner") { req async throws -> String in
        let host = req.query["host"] ?? ""
        guard partners.contains(host) else { throw Abort(.badRequest) }
        let res = try await req.client.get(URI(string: "https://\(host)/status"))
        return "\(res.status.code)"
    }

    app.get("item") { req async throws -> String in
        let id = req.parameters.get("id", as: Int.self) ?? 0
        let res = try await req.client.get("https://api.example.com/items/\(id)")
        return "\(res.status.code)"
    }

    app.get("search") { req async throws -> String in
        let q = req.query["q"] ?? ""
        let res = try await req.client.get("https://api.example.com/search") { out in
            try out.query.encode(["q": q])
        }
        return "\(res.status.code)"
    }
}
