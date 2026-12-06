// Sample for sf-kt-redirect: must not be caught. A path on this site with a fixed first part, and
// an address checked by the app's own helper.
package shop.web

import io.ktor.server.application.call
import io.ktor.server.response.respondRedirect
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import org.springframework.stereotype.Controller
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam

@Controller
class SafeLoginController {
    @GetMapping("/safe/order")
    fun order(@RequestParam id: String): String = "redirect:/orders/$id"

    @GetMapping("/safe/next")
    fun next(@RequestParam next: String): String {
        if (!isSafeRedirectUrl(next)) return "redirect:/"
        return "redirect:$next"
    }

    private fun isSafeRedirectUrl(url: String) = url.startsWith("/") && !url.startsWith("//")
}

fun Route.safeKtorRedirects() {
    get("/safe/go/{id}") {
        call.respondRedirect("/items/${call.parameters["id"]}")
    }
}
