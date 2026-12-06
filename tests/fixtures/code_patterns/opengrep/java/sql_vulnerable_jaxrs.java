// Sample for sf-java-sql: JAX-RS parameters reach SQL text. Each marked line must be caught.
package shop.api;

import java.sql.Connection;
import java.sql.SQLException;
import javax.ws.rs.GET;
import javax.ws.rs.POST;
import javax.ws.rs.Path;
import javax.ws.rs.QueryParam;

@Path("/stock")
public class StockResource {
    private Connection connection;

    @GET
    public String level(@QueryParam("sku") String sku) throws SQLException {
        var rs = connection.createStatement().executeQuery("SELECT level FROM stock WHERE sku = '" + sku + "'"); // expect: sf-java-sql
        return rs.next() ? rs.getString(1) : "";
    }

    @POST
    public void note(String body) throws SQLException {
        connection.createStatement().executeUpdate("INSERT INTO notes (text) VALUES ('" + body + "')"); // expect: sf-java-sql
    }
}
