// Sample for sf-kt-xss: HTML built from request data and returned as a Spring response body, and
// a servlet writing it. Each marked line must be caught.
package shop.web

import javax.servlet.http.HttpServletRequest
import javax.servlet.http.HttpServletResponse
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController

@RestController
class BannerController {
    @GetMapping("/banner")
    fun banner(@RequestParam title: String): String = "<div class=\"banner\">$title</div>" // expect: sf-kt-xss

    @GetMapping("/greet")
    fun greet(request: HttpServletRequest, response: HttpServletResponse) {
        response.contentType = "text/html"
        response.writer.println("<p>Hello " + request.getParameter("name") + "</p>") // expect: sf-kt-xss
    }
}
