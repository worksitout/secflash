// Sample for sf-java-shell: request data reaches a command. Each marked line must be caught.
package shop.web;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class PingServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        String host = request.getParameter("host");
        Runtime.getRuntime().exec("ping -c 1 " + host); // expect: sf-java-shell
        Runtime r = Runtime.getRuntime();
        String[] args = {"sh", "-c", "nslookup " + host};
        r.exec(args); // expect: sf-java-shell
        String[] env = {"LD_PRELOAD=" + request.getParameter("lib")};
        r.exec(new String[] {"/usr/bin/report"}, env); // expect: sf-java-shell
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        List<String> argList = new ArrayList<>();
        argList.add("sh");
        argList.add("-c");
        argList.add("convert " + request.getHeader("X-File"));
        ProcessBuilder pb = new ProcessBuilder();
        pb.command(argList); // expect: sf-java-shell
        pb.start();
        new ProcessBuilder("git", "log", request.getParameter("ref")).start(); // expect: sf-java-shell
        // A list that turns only some values away is no allow-list.
        String tool = request.getParameter("tool");
        if (java.util.Set.of("rm", "shutdown").contains(tool)) {
            return;
        }
        Runtime.getRuntime().exec("/opt/tools/" + tool); // expect: sf-java-shell
    }
}
