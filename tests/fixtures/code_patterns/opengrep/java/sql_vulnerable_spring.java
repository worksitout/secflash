// Sample for sf-java-sql: Spring MVC parameters reach SQL text through JdbcTemplate and JPA.
// Each marked line must be caught.
package shop.web;

import java.util.List;
import java.util.Map;
import javax.persistence.EntityManager;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ProductController {
    private final JdbcTemplate jdbcTemplate;
    private final EntityManager entityManager;

    public ProductController(JdbcTemplate jdbcTemplate, EntityManager entityManager) {
        this.jdbcTemplate = jdbcTemplate;
        this.entityManager = entityManager;
    }

    @GetMapping("/products")
    public List<Map<String, Object>> search(@RequestParam("q") String q) {
        return jdbcTemplate.queryForList("SELECT * FROM products WHERE name LIKE '%" + q + "%'"); // expect: sf-java-sql
    }

    @GetMapping("/products/{category}")
    public List<?> byCategory(@PathVariable String category) {
        String jpql = "SELECT p FROM Product p WHERE p.category = '" + category + "'";
        return entityManager.createQuery(jpql).getResultList(); // expect: sf-java-sql
    }

    @PostMapping("/products/filter")
    public List<?> filter(@RequestBody Filter filter) {
        String where = " WHERE colour = '" + filter.getColour() + "'";
        return entityManager.createNativeQuery("SELECT * FROM products" + where).getResultList(); // expect: sf-java-sql
    }

    @GetMapping("/products/count")
    public Integer count(String brand) {
        return jdbcTemplate.queryForObject("SELECT count(*) FROM products WHERE brand = '" + brand + "'", Integer.class); // expect: sf-java-sql
    }

    public static class Filter {
        private String colour;

        public String getColour() {
            return colour;
        }
    }
}
