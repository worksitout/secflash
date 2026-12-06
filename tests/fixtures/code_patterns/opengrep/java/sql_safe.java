// Sample for sf-java-sql: must not be caught. Bound ? marks and named parameters, a number read
// out of the text, a Criteria query, and SQL built only from the app's own constants.
package shop.web;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;
import javax.persistence.EntityManager;
import javax.persistence.criteria.CriteriaBuilder;
import javax.persistence.criteria.CriteriaQuery;
import javax.persistence.criteria.Root;
import javax.servlet.http.HttpServletRequest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SafeProductController {
    private JdbcTemplate jdbcTemplate;
    private NamedParameterJdbcTemplate named;
    private EntityManager entityManager;
    private Connection connection;

    @GetMapping("/safe/products")
    public List<Map<String, Object>> search(@RequestParam String q) {
        return jdbcTemplate.queryForList("SELECT * FROM products WHERE name = ?", q);
    }

    @GetMapping("/safe/named")
    public List<Map<String, Object>> named(@RequestParam String q) {
        return named.queryForList("SELECT * FROM products WHERE name = :q", Map.of("q", q));
    }

    @GetMapping("/safe/products/{id}")
    public Object one(@PathVariable Long id) {
        return entityManager.createQuery("SELECT p FROM Product p WHERE p.id = " + id).getSingleResult();
    }

    @GetMapping("/safe/page")
    public List<Map<String, Object>> page(HttpServletRequest request) {
        int page = Integer.parseInt(request.getParameter("page"));
        return jdbcTemplate.queryForList("SELECT * FROM products LIMIT 20 OFFSET " + page * 20);
    }

    @GetMapping("/safe/criteria")
    public List<Product> criteria(@RequestParam String name) {
        CriteriaBuilder cb = entityManager.getCriteriaBuilder();
        CriteriaQuery<Product> cq = cb.createQuery(Product.class);
        Root<Product> root = cq.from(Product.class);
        return entityManager.createQuery(cq.where(cb.equal(root.get("name"), name))).getResultList();
    }

    @GetMapping("/safe/jdbc")
    public void jdbc(HttpServletRequest request) throws SQLException {
        PreparedStatement ps = connection.prepareStatement("SELECT * FROM orders WHERE customer = ?");
        ps.setString(1, request.getParameter("customer"));
        ps.executeQuery();
    }

    public static class Product {
        private String name;
    }
}
