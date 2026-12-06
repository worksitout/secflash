// Sample for sf-java-ssrf: must not be caught. A fixed host with the value in its path or query,
// a host checked against the app's own list, and an id that picks the address.
package shop.web;

import java.util.Map;
import java.util.Set;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;

@RestController
public class SafePreviewController {
    private final RestTemplate restTemplate = new RestTemplate();
    private static final Set<String> HOSTS = Set.of("https://cdn.example.com/a.png");

    @GetMapping("/safe/weather")
    public String weather(@RequestParam String city) {
        return restTemplate.getForObject("https://api.weather.example/v1/today?city=" + city, String.class);
    }

    @GetMapping("/safe/user")
    public String user(@RequestParam String name) {
        return restTemplate.getForObject(String.format("https://api.example.com/users/%s", name), String.class);
    }

    @GetMapping("/safe/listed")
    public String listed(@RequestParam String url) {
        if (!HOSTS.contains(url)) {
            return "";
        }
        return restTemplate.getForObject(url, String.class);
    }

    @GetMapping("/safe/item")
    public String item(@RequestParam String id) {
        long n = Long.parseLong(id);
        return restTemplate.getForObject("http://inventory/items/" + n, String.class, Map.of());
    }
}
