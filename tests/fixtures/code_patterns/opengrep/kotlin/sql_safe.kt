// Sample for sf-kt-sql: must not be caught. Bound ? marks and named parameters, a number read
// out of the text, Exposed's DSL, and a value checked against the app's own list.
package shop.web

import io.ktor.server.application.call
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController

@RestController
class SafeProductController(private val jdbcTemplate: JdbcTemplate) {
    private val sorts = setOf("name", "price")

    @GetMapping("/safe/products")
    fun search(@RequestParam q: String): List<Map<String, Any>> =
        jdbcTemplate.queryForList("SELECT * FROM products WHERE name = ?", q)

    @GetMapping("/safe/products/{id}")
    fun one(@PathVariable id: Long): Map<String, Any> =
        jdbcTemplate.queryForMap("SELECT * FROM products WHERE id = $id")

    @GetMapping("/safe/page")
    fun page(@RequestParam page: String): List<Map<String, Any>> {
        val n = page.toInt()
        return jdbcTemplate.queryForList("SELECT * FROM products LIMIT 20 OFFSET ${n * 20}")
    }

    @GetMapping("/safe/sorted")
    fun sorted(@RequestParam sort: String): List<Map<String, Any>> {
        if (sort !in sorts) return emptyList()
        return jdbcTemplate.queryForList("SELECT * FROM products ORDER BY $sort")
    }
}

fun Route.safeStock() {
    get("/safe/stock/{n}") {
        val n = call.parameters["n"]?.toIntOrNull() ?: 0
        call.respondText(n.toString())
    }
}
