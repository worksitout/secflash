// Sample for sf-java-xss: request data written into an HTML page unescaped. Each marked line must
// be caught.
package shop.web;

import java.io.IOException;
import java.io.PrintWriter;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class GreetServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        response.setContentType("text/html;charset=UTF-8");
        String name = request.getParameter("name");
        PrintWriter out = response.getWriter();
        out.println("<h1>Hello " + name + "</h1>"); // expect: sf-java-xss
        response.getWriter().format("<p>%s</p>", request.getHeader("X-Note")); // expect: sf-java-xss
    }
}
