// Sample for sf-kt-shell: must not be caught. A fixed command, a number, and a value checked
// against the app's own list.
package shop.routes

import io.ktor.server.application.call
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get

private val reports = setOf("daily", "weekly")

fun Route.safeTools() {
    get("/safe/uptime") {
        Runtime.getRuntime().exec("uptime")
        call.respondText("ok")
    }
    get("/safe/wait") {
        val n = call.request.queryParameters["n"]?.toIntOrNull() ?: 1
        ProcessBuilder("sleep", n.toString()).start()
        call.respondText("ok")
    }
    get("/safe/report") {
        val name = call.request.queryParameters["name"] ?: ""
        if (name !in reports) {
            call.respondText("no")
            return@get
        }
        ProcessBuilder("/opt/reports/run", name).start()
        call.respondText("ok")
    }
}
