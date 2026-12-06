// Sample for the own-java flow rules: request data in a command, an object loader, an outgoing
// address, a redirect, the response body and a file path.
package shop.tools;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.net.URL;
import java.util.Base64;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.ModelAndView;

public class Tools {
  public void ping(HttpServletRequest request) throws Exception {
    String host = request.getParameter("host");
    Runtime.getRuntime().exec("ping -c 1 " + host); // expect: own-java-shell
  }

  @PostMapping("/restore")
  public Object restore(@RequestParam String saved) throws Exception {
    byte[] bytes = Base64.getDecoder().decode(saved);
    ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes)); // expect: own-java-deserialize
    return in.readObject();
  }

  @PostMapping("/preview")
  public byte[] preview(@RequestParam String url) throws Exception {
    try (InputStream in = new URL(url).openStream()) { // expect: own-java-ssrf
      return in.readAllBytes();
    }
  }

  public void back(HttpServletRequest request, HttpServletResponse response) throws Exception {
    response.sendRedirect(request.getParameter("next")); // expect: own-java-redirect
  }

  @PostMapping("/done")
  public ModelAndView done(@RequestParam String target) {
    return new ModelAndView("redirect:" + target); // expect: own-java-redirect
  }

  public void hello(HttpServletRequest request, HttpServletResponse response) throws Exception {
    String name = request.getParameter("name");
    response.getWriter().println("<h1>Hello " + name + "</h1>"); // expect: own-java-xss
  }

  public File report(HttpServletRequest request) {
    return new File("/srv/reports", request.getParameter("file")); // expect: own-java-path
  }
}
