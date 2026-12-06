// Sample for sf-kt-sql, first half of a two-file case: the request is read here and handed on.
// The SQL is built in sql_vulnerable_split_service.kt, where the line must be caught.
package shop.web

import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import shop.data.CustomerDirectory

@RestController
class CustomerController(private val customers: CustomerDirectory) {
    @GetMapping("/customers")
    fun find(@RequestParam who: String): List<String> = customers.lookup(who)
}
