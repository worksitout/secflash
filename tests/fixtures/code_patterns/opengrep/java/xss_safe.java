// Sample for sf-java-xss: must not be caught. Escaped text, a JSON or plain-text answer, a
// Spring answer with no HTML in it, and a number.
package shop.web;

import java.io.IOException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.owasp.encoder.Encode;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.HtmlUtils;

public class SafeGreetServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        response.setContentType("text/html");
        String name = request.getParameter("name");
        response.getWriter().println("<h1>Hello " + Encode.forHtml(name) + "</h1>");
        response.getWriter().println("<p>" + HtmlUtils.htmlEscape(request.getHeader("X-Note")) + "</p>");
        int n = Integer.parseInt(request.getParameter("n"));
        response.getWriter().println("<p>" + n + "</p>");
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        response.setContentType("application/json");
        response.getWriter().write("{\"echo\": \"" + request.getParameter("q") + "\"}");
    }

    @RestController
    public static class SafeBannerController {
        @GetMapping("/safe/banner")
        public String banner(@RequestParam String title) {
            return "Banner saved: " + title;
        }
    }
}
