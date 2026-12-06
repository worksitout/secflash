// Sample for sf-kt-sql: Spring MVC parameters reach SQL text. Each marked line must be caught.
package shop.web

import javax.persistence.EntityManager
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController

data class Filter(val colour: String)

@RestController
class ProductController(private val jdbcTemplate: JdbcTemplate, private val entityManager: EntityManager) {

    @GetMapping("/products")
    fun search(@RequestParam("q") q: String): List<Map<String, Any>> {
        return jdbcTemplate.queryForList("SELECT * FROM products WHERE name LIKE '%$q%'") // expect: sf-kt-sql
    }

    @GetMapping("/products/{category}")
    fun byCategory(@PathVariable category: String): List<*> =
        entityManager.createQuery("SELECT p FROM Product p WHERE p.category = '" + category + "'").resultList // expect: sf-kt-sql

    @PostMapping("/products/filter")
    fun filter(@RequestBody filter: Filter): List<*> {
        val sql = "SELECT * FROM products WHERE colour = '${filter.colour}'"
        return entityManager.createNativeQuery(sql).resultList // expect: sf-kt-sql
    }

    @GetMapping("/products/count")
    fun count(brand: String): Int? {
        return jdbcTemplate.queryForObject("SELECT count(*) FROM products WHERE brand = '$brand'", Int::class.java) // expect: sf-kt-sql
    }
}
