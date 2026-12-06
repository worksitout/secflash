// Sample for sf-swift-ssrf (Vapor's client, AsyncHTTPClient, URLSession): must be caught on the
// marked lines. An address from the request fetched by the server.
import AsyncHTTPClient
import Foundation
import Vapor

func routes(_ app: Application) throws {
    app.get("preview") { req async throws -> String in
        let target = req.query["url"] ?? ""
        let res = try await req.client.get(URI(string: target)) // expect: sf-swift-ssrf
        return res.body.map { String(buffer: $0) } ?? ""
    }

    app.post("hook") { req async throws -> HTTPStatus in
        let hook = try req.content.decode(HookInput.self)
        var request = HTTPClientRequest(url: hook.callback) // expect: sf-swift-ssrf
        request.method = .POST
        _ = try await HTTPClient.shared.execute(request, timeout: .seconds(5))
        return .ok
    }

    app.get("avatar") { req async throws -> String in
        let host = req.headers.first(name: "X-Avatar-Host") ?? ""
        let url = URL(string: "https://\(host)/avatar.png")!
        let (data, _) = try await URLSession.shared.data(from: url) // expect: sf-swift-ssrf
        return "\(data.count)"
    }
}
