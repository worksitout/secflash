// Sample for sf-swift-shell (Vapor, Foundation's Process): must be caught on the marked lines.
// Text handed to sh -c, system() and popen(), and a program picked by the request.
import Foundation
import Vapor

func routes(_ app: Application) throws {
    app.get("ping") { req -> String in
        let host = req.query["host"] ?? "localhost"
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/bin/sh")
        task.arguments = ["-c", "ping -c 1 \(host)"] // expect: sf-swift-shell
        try task.run()
        return "started"
    }

    app.post("convert") { req -> String in
        let input = try req.content.decode(ConvertInput.self)
        let line = "convert " + input.file + " out.png"
        let process = Process.launchedProcess(launchPath: "/bin/bash", arguments: ["-c", line]) // expect: sf-swift-shell
        process.waitUntilExit()
        return "done"
    }

    app.get("lookup") { req -> String in
        let name = req.parameters.get("name") ?? ""
        system("nslookup \(name)") // expect: sf-swift-shell
        let pipe = popen("whois " + name, "r") // expect: sf-swift-shell
        pclose(pipe)
        return "ok"
    }

    app.get("tool") { req -> String in
        let tool = req.headers.first(name: "X-Tool") ?? "/usr/bin/true"
        let task = Process()
        task.executableURL = URL(fileURLWithPath: tool) // expect: sf-swift-shell
        try task.run()
        return "ran"
    }
}
