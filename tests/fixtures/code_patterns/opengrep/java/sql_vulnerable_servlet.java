// Sample for sf-java-sql: request data from a servlet's getters reaches SQL text. Each marked
// line must be caught.
package shop.web;

import java.io.IOException;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class OrdersServlet extends HttpServlet {
    private Connection connection;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        String customer = request.getParameter("customer");
        String sql = "SELECT * FROM orders WHERE customer = '" + customer + "'";
        try {
            Statement st = connection.createStatement();
            ResultSet rs = st.executeQuery(sql); // expect: sf-java-sql
            rs.close();
        } catch (java.sql.SQLException e) {
            throw new IOException(e);
        }
    }

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String region = "";
        for (Cookie c : req.getCookies()) {
            if (c.getName().equals("region")) {
                region = c.getValue();
            }
        }
        StringBuilder sb = new StringBuilder("DELETE FROM carts WHERE region = '");
        sb.append(region);
        sb.append("'");
        try {
            connection.prepareStatement(sb.toString()).executeUpdate(); // expect: sf-java-sql
            String sort = req.getHeader("X-Sort");
            connection.createStatement().execute(String.format("SELECT * FROM items ORDER BY %s", sort)); // expect: sf-java-sql
        } catch (java.sql.SQLException e) {
            throw new IOException(e);
        }
    }
}
