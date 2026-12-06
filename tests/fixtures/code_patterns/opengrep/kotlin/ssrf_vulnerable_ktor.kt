// Sample for sf-kt-ssrf: request data picks where the server connects. Each marked line must be
// caught.
package shop.routes

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.server.application.call
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import java.net.URL

fun Route.previewRoutes(client: HttpClient) {
    get("/preview") {
        val url = call.request.queryParameters["url"] ?: ""
        call.respondText(client.get(url).bodyAsText()) // expect: sf-kt-ssrf
    }
    get("/image") {
        val src = call.request.queryParameters["src"] ?: ""
        call.respondText(URL(src).readText()) // expect: sf-kt-ssrf
    }
}
