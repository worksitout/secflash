// Careful version: values go in as parameters; only the app's own words are joined in.
package shop.orders;

import java.sql.Connection;
import java.sql.PreparedStatement;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

public class OrderLookup {
  private static final String TABLE = "orders";
  private final JdbcTemplate jdbc;
  private final Connection connection;

  @GetMapping("/orders")
  public void byCustomer(@RequestParam String customer) throws Exception {
    PreparedStatement statement =
        connection.prepareStatement("SELECT id, total FROM orders WHERE customer = ?");
    statement.setString(1, customer);
    statement.executeQuery();
  }

  public int countFor(String status) {
    return jdbc.queryForObject(
        "SELECT count(*) FROM " + TABLE + " WHERE status = ?", Integer.class, status);
  }

  public void byId(long id, int limit) {
    jdbc.query("SELECT id FROM orders WHERE id = " + id + " LIMIT " + limit, rows -> {});
  }

  public void open() {
    String state = "open";
    jdbc.query("SELECT id FROM orders WHERE state = '" + state + "'", rows -> {});
  }

  public void note(java.util.Map<String, String> cache, String key) {
    cache.update("last = " + key);
    log.query("picked the row from the list where name = " + key);
  }
}
