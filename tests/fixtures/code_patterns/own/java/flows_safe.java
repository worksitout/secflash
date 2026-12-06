// Careful version: fixed commands, listed hosts, the app's own paths, escaped output and file
// names with their folders cut off.
package shop.tools;

import java.io.File;
import java.net.URL;
import java.util.Set;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.apache.commons.io.FilenameUtils;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.ModelAndView;
import org.springframework.web.util.HtmlUtils;

public class CarefulTools {
  private static final Set<String> ALLOWED_HOSTS = Set.of("status.example.com");

  public void ping() throws Exception {
    new ProcessBuilder("ping", "-c", "1", "status.example.com").start();
  }

  @PostMapping("/preview")
  public byte[] preview(@RequestParam String url) throws Exception {
    URL parsed = new URL(url);
    if (!ALLOWED_HOSTS.contains(parsed.getHost())) {
      throw new IllegalArgumentException("host not allowed");
    }
    return parsed.openStream().readAllBytes();
  }

  @PostMapping("/done")
  public ModelAndView done(@RequestParam Integer step) {
    String target = step > 1 ? "/checkout" : "/cart";
    return new ModelAndView("redirect:" + target);
  }

  public void back(HttpServletRequest request, HttpServletResponse response) throws Exception {
    response.sendRedirect("/orders/" + Long.parseLong(request.getParameter("id")));
  }

  public void hello(HttpServletRequest request, HttpServletResponse response) throws Exception {
    String name = request.getParameter("name");
    response.getWriter().println("<h1>Hello " + HtmlUtils.htmlEscape(name) + "</h1>");
    response.getWriter().println(request.getParameter("debug") != null ? "<p>debug</p>" : "");
  }

  public File report(HttpServletRequest request) {
    return new File("/srv/reports", FilenameUtils.getName(request.getParameter("file")));
  }
}
