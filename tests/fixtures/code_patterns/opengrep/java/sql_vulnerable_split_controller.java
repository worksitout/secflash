// Sample for sf-java-sql, first half of a two-file case: the request is read here and handed
// on. The SQL is built in sql_vulnerable_split_service.java, where the line must be caught.
package shop.web;

import java.util.List;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import shop.data.CustomerDirectory;

@RestController
public class CustomerController {
    private final CustomerDirectory customers;

    public CustomerController(CustomerDirectory customers) {
        this.customers = customers;
    }

    @GetMapping("/customers")
    public List<String> find(@RequestParam String who) {
        return customers.lookup(who);
    }
}
