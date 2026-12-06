// Sample for sf-kt-sql, second half of a two-file case: nothing here reads what was sent.
// The name comes from sql_vulnerable_split_controller.kt; the marked line must be caught.
package shop.data

import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.stereotype.Service

@Service
class CustomerDirectory(private val jdbcTemplate: JdbcTemplate) {
    fun lookup(who: String): List<String> =
        jdbcTemplate.queryForList("SELECT name FROM customers WHERE name LIKE '%$who%'", String::class.java) // expect: sf-kt-sql
}
