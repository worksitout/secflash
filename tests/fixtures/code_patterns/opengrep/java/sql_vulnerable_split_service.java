// Sample for sf-java-sql, second half of a two-file case: nothing here reads what was sent.
// The name comes from sql_vulnerable_split_controller.java; the marked line must be caught.
package shop.data;

import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

@Service
public class CustomerDirectory {
    private final JdbcTemplate jdbcTemplate;

    public CustomerDirectory(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public List<String> lookup(String who) {
        return jdbcTemplate.queryForList("SELECT name FROM customers WHERE name LIKE '%" + who + "%'", String.class); // expect: sf-java-sql
    }
}
