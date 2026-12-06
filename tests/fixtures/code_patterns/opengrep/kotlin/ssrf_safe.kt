// Sample for sf-kt-ssrf: must not be caught. A fixed host with the value in its path or query,
// and an address checked against the app's own list.
package shop.routes

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.server.application.call
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get

private val allowed = setOf("https://cdn.example.com/logo.png")

fun Route.safePreview(client: HttpClient) {
    get("/safe/weather") {
        val city = call.request.queryParameters["city"] ?: ""
        call.respondText(client.get("https://api.weather.example/v1/today?city=$city").bodyAsText())
    }
    get("/safe/listed") {
        val url = call.request.queryParameters["url"] ?: ""
        if (url !in allowed) return@get
        call.respondText(client.get(url).bodyAsText())
    }
}
