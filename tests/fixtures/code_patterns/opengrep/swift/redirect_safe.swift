// Sample for sf-swift-redirect: must not be caught. A path on this site checked first, an
// address picked from the app's own list, a number in a fixed address, and a fixed address.
import Vapor

let places = ["/home", "/account"]

func routes(_ app: Application) throws {
    app.post("login") { req -> Response in
        let next = req.query["next"] ?? "/"
        guard next.hasPrefix("/"), !next.hasPrefix("//") else { return req.redirect(to: "/") }
        return req.redirect(to: next)
    }

    app.get("menu") { req -> Response in
        let to = req.query["to"] ?? "/home"
        guard places.contains(to) else { return req.redirect(to: "/home") }
        return req.redirect(to: to)
    }

    app.get("order") { req -> Response in
        let id = req.parameters.get("id", as: Int.self) ?? 0
        return req.redirect(to: "/orders/\(id)")
    }

    app.get("logout") { req -> Response in
        return req.redirect(to: "/goodbye")
    }
}
