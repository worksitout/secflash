// Sample for sf-java-redirect: must not be caught. A path on this site with a fixed first part,
// a number, and an address checked by the app's own helper.
package shop.web;

import java.io.IOException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class SafeLoginController {
    @GetMapping("/safe/order")
    public String order(@RequestParam String id) {
        return "redirect:/orders/" + id;
    }

    @GetMapping("/safe/page")
    public void page(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.sendRedirect(request.getContextPath() + "/pages/" + request.getParameter("p"));
    }

    @GetMapping("/safe/next")
    public String next(@RequestParam String next) {
        if (!isSafeRedirectUrl(next)) {
            return "redirect:/";
        }
        return "redirect:" + next;
    }

    private boolean isSafeRedirectUrl(String url) {
        return url.startsWith("/") && !url.startsWith("//");
    }
}
