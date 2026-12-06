// Sample for sf-swift-redirect (Vapor, Hummingbird): must be caught on the marked lines. A
// redirect to an address from the request, with no check that it stays on this site.
import Hummingbird
import Vapor

func routes(_ app: Application) throws {
    app.post("login") { req -> Response in
        let next = req.query["next"] ?? "/"
        return req.redirect(to: next) // expect: sf-swift-redirect
    }

    app.get("out") { req -> Response in
        let to = req.headers.first(name: "Referer") ?? "/"
        let res = Response(status: .seeOther)
        res.headers.replaceOrAdd(name: .location, value: to) // expect: sf-swift-redirect
        return res
    }
}

func addRoutes(router: Router<BasicRequestContext>) {
    router.get("/go") { request, context -> Response in
        let target = request.uri.queryParameters["target"].map(String.init) ?? "/"
        return Response.redirect(to: target) // expect: sf-swift-redirect
    }
}
