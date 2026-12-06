// Sample for sf-kt-shell: a Ktor route's parameters reach a command. Each marked line must be
// caught.
package shop.routes

import io.ktor.server.application.call
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get

fun Route.toolRoutes() {
    get("/ping") {
        val host = call.request.queryParameters["host"]
        Runtime.getRuntime().exec("ping -c 1 $host") // expect: sf-kt-shell
        call.respondText("sent")
    }
    get("/convert/{file}") {
        val file = call.parameters["file"] ?: ""
        ProcessBuilder(listOf("sh", "-c", "convert $file out.png")).start() // expect: sf-kt-shell
        call.respondText("done")
    }
}
