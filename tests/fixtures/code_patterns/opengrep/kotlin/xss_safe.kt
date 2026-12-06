// Sample for sf-kt-xss: must not be caught. kotlinx.html's own escaping, an escaped value, plain
// text, JSON, and a Spring answer with no HTML in it.
package shop.routes

import io.ktor.http.ContentType
import io.ktor.server.application.call
import io.ktor.server.html.respondHtml
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import kotlinx.html.body
import kotlinx.html.h1
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.util.HtmlUtils

fun Route.safeGreet() {
    get("/safe/hello") {
        val name = call.request.queryParameters["name"] ?: ""
        call.respondHtml { body { h1 { +name } } }
        call.respondText("<h1>Hello ${HtmlUtils.htmlEscape(name)}</h1>", ContentType.Text.Html)
        call.respondText("Hello $name", ContentType.Text.Plain)
    }
}

@RestController
class SafeBannerController {
    @GetMapping("/safe/banner")
    fun banner(@RequestParam title: String): String = "Banner saved: $title"
}
