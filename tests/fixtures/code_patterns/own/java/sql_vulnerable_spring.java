// Sample for own-java-sql: SQL text joined with a value and run (JDBC, JdbcTemplate, JPA).
package shop.orders;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class OrderSearch {
  private final JdbcTemplate jdbc;
  private final Connection connection;

  @GetMapping("/orders")
  public ResultSet byCustomer(@RequestParam String customer) throws Exception {
    String sql = "SELECT id, total FROM orders WHERE customer = '" + customer + "'";
    Statement statement = connection.createStatement();
    return statement.executeQuery(sql); // expect: own-java-sql
  }

  @GetMapping("/orders/raw")
  public ResultSet raw(@RequestParam String query) throws Exception {
    return connection.createStatement().executeQuery(query); // expect: own-java-sql
  }

  public int countFor(String status) {
    return jdbc.queryForObject( // expect: own-java-sql
        "SELECT count(*) FROM orders WHERE status = '" + status + "'", Integer.class);
  }

  public void rename(String name) {
    jdbc.update(String.format("UPDATE shops SET name = '%s' WHERE id = 1", name)); // expect: own-java-sql
  }

  @GetMapping("/orders/sorted")
  public void sorted(@RequestParam String column) throws Exception {
    connection.prepareStatement("SELECT id FROM orders ORDER BY " + column); // expect: own-java-sql
  }
}
