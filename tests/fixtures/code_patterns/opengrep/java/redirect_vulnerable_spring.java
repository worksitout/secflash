// Sample for sf-java-redirect: request data picks where a redirect goes. Each marked line must
// be caught.
package shop.web;

import java.io.IOException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.view.RedirectView;

@Controller
public class LoginController {
    @GetMapping("/after-login")
    public String afterLogin(@RequestParam("next") String next) {
        return "redirect:" + next; // expect: sf-java-redirect
    }

    @GetMapping("/out")
    public void out(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.sendRedirect(request.getParameter("to")); // expect: sf-java-redirect
    }

    @GetMapping("/away")
    public RedirectView away(@RequestParam String target) {
        return new RedirectView(target); // expect: sf-java-redirect
    }

    @GetMapping("/moved")
    public void moved(HttpServletRequest request, HttpServletResponse response) {
        response.setStatus(302);
        response.setHeader("Location", request.getHeader("Referer-Target")); // expect: sf-java-redirect
    }
}
