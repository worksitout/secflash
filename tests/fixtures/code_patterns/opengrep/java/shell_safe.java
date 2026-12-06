// Sample for sf-java-shell: must not be caught. A fixed command, a number read out of the
// text, and a value checked against a list of the app's own.
package shop.web;

import java.io.IOException;
import java.util.Set;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SafeToolsController {
    private static final Set<String> REPORTS = Set.of("daily", "weekly");

    @GetMapping("/tools/uptime")
    public String uptime() throws IOException {
        Runtime.getRuntime().exec("uptime");
        return "ok";
    }

    @GetMapping("/tools/wait")
    public String waitFor(@RequestParam String seconds) throws IOException {
        int n = Integer.parseInt(seconds);
        new ProcessBuilder("sleep", String.valueOf(n)).start();
        return "ok";
    }

    @GetMapping("/tools/report")
    public String report(@RequestParam String name) throws IOException {
        if (!REPORTS.contains(name)) {
            return "no";
        }
        new ProcessBuilder("/opt/reports/run", name).start();
        return "ok";
    }
}
