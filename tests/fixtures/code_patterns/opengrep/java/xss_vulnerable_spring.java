// Sample for sf-java-xss: HTML built from request data and returned as a Spring response body.
// Each marked line must be caught.
package shop.web;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class BannerController {
    @GetMapping("/banner")
    public String banner(@RequestParam String title) {
        return "<div class=\"banner\">" + title + "</div>"; // expect: sf-java-xss
    }

    @GetMapping("/notice")
    public ResponseEntity<String> notice(@RequestParam String text) {
        return ResponseEntity.ok("<p>" + text + "</p>"); // expect: sf-java-xss
    }
}
