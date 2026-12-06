// Sample for sf-java-path: a servlet's request data reaches a file path, with the classes named in
// full and behind a check of a fixed prefix (which "/srv/files/../../etc/passwd" passes). Each
// marked line must be caught.
package shop.web;

import java.io.IOException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class ExportServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        String name = request.getParameter("name");
        java.io.File target = new java.io.File("/srv/exports/" + name); // expect: sf-java-path
        response.getWriter().println(target.exists() ? "ready" : "missing");
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        String path = request.getParameter("path");
        if (!path.startsWith("/srv/files/")) {
            response.sendError(403);
            return;
        }
        try (java.io.FileInputStream in = new java.io.FileInputStream(path)) { // expect: sf-java-path
            response.getOutputStream().write(in.readAllBytes());
        }
    }
}
