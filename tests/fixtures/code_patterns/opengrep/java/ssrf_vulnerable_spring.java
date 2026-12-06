// Sample for sf-java-ssrf: request data picks where the server connects. Each marked line must
// be caught.
package shop.web;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URL;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.reactive.function.client.WebClient;

@RestController
public class PreviewController {
    private final RestTemplate restTemplate = new RestTemplate();
    private final WebClient webClient = WebClient.create();
    private final HttpClient http = HttpClient.newHttpClient();

    @GetMapping("/preview")
    public String preview(@RequestParam String url) {
        return restTemplate.getForObject(url, String.class); // expect: sf-java-ssrf
    }

    @GetMapping("/fetch")
    public String fetch(@RequestParam String target) {
        return webClient.get().uri(target).retrieve().bodyToMono(String.class).block(); // expect: sf-java-ssrf
    }

    @GetMapping("/image")
    public byte[] image(@RequestParam String src) throws IOException {
        URL u = new URL(src);
        try (InputStream in = u.openStream()) { // expect: sf-java-ssrf
            return in.readAllBytes();
        }
    }

    @GetMapping("/hook")
    public int hook(@RequestParam String callback) throws Exception {
        HttpRequest req = HttpRequest.newBuilder(URI.create(callback)).build(); // expect: sf-java-ssrf
        return http.send(req, HttpResponse.BodyHandlers.discarding()).statusCode();
    }
}
