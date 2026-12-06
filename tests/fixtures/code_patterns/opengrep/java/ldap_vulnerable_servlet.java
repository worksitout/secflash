// Sample for sf-java-ldap: request data reaches an LDAP search filter. The marked line must be
// caught.
package shop.web;

import java.io.IOException;
import javax.naming.NamingException;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class DirectoryServlet extends HttpServlet {
    private DirContext ctx;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        String user = request.getParameter("user");
        String filter = "(&(objectClass=person)(uid=" + user + "))";
        try {
            ctx.search("ou=people,dc=shop,dc=example", filter, new SearchControls()); // expect: sf-java-ldap
        } catch (NamingException e) {
            throw new IOException(e);
        }
    }
}
