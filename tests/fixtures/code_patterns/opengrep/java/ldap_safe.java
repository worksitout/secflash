// Sample for sf-java-ldap: must not be caught. The value is escaped for a filter, or passed as a
// filter argument ({0}) that JNDI escapes itself.
package shop.web;

import java.io.IOException;
import javax.naming.NamingException;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.springframework.ldap.support.LdapEncoder;

public class SafeDirectoryServlet extends HttpServlet {
    private DirContext ctx;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        String user = request.getParameter("user");
        try {
            ctx.search("ou=people", "(uid=" + LdapEncoder.filterEncode(user) + ")", new SearchControls());
            ctx.search("ou=people", "(uid={0})", new Object[] {user}, new SearchControls());
        } catch (NamingException e) {
            throw new IOException(e);
        }
    }
}
