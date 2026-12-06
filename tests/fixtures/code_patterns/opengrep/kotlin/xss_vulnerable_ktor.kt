// Sample for sf-kt-xss: request data sent as HTML unescaped. Each marked line must be caught.
package shop.routes

import io.ktor.http.ContentType
import io.ktor.server.application.call
import io.ktor.server.html.respondHtml
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import kotlinx.html.body
import kotlinx.html.div
import kotlinx.html.unsafe

fun Route.greetRoutes() {
    get("/hello") {
        val name = call.request.queryParameters["name"]
        call.respondText("<h1>Hello $name</h1>", ContentType.Text.Html) // expect: sf-kt-xss
    }
    get("/note") {
        val note = call.request.queryParameters["note"] ?: ""
        call.respondHtml {
            body {
                div {
                    unsafe { +note } // expect: sf-kt-xss
                }
            }
        }
    }
}
