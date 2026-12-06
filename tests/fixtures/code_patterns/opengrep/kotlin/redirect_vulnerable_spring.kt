// Sample for sf-kt-redirect: request data picks where a redirect goes. Each marked line must be
// caught.
package shop.web

import io.ktor.server.application.call
import io.ktor.server.response.respondRedirect
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import javax.servlet.http.HttpServletRequest
import javax.servlet.http.HttpServletResponse
import org.springframework.stereotype.Controller
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam

@Controller
class LoginController {
    @GetMapping("/after-login")
    fun afterLogin(@RequestParam("next") next: String): String = "redirect:$next" // expect: sf-kt-redirect

    @GetMapping("/back")
    fun back(@RequestParam to: String): String {
        return "redirect:" + to // expect: sf-kt-redirect
    }

    @GetMapping("/out")
    fun out(request: HttpServletRequest, response: HttpServletResponse) {
        response.sendRedirect(request.getParameter("to")) // expect: sf-kt-redirect
    }
}

fun Route.ktorRedirects() {
    get("/go") {
        call.respondRedirect(call.request.queryParameters["url"] ?: "/") // expect: sf-kt-redirect
    }
}
