// Sample for own-swift-shell (Vapor, a command-line tool): must be caught on the marked lines.
// A value pasted into the text a shell runs.
import Foundation
import Vapor

func routes(_ app: Application) throws {
    app.get("ping") { req -> String in
        let host = req.query["host"] ?? "localhost"
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/bin/sh")
        task.arguments = ["-c", "ping -c 1 \(host)"] // expect: own-swift-shell
        try task.run()
        return "started"
    }
}

func compress(file: String) {
    let task = Process()
    task.launchPath = "/bin/bash"
    task.arguments = ["-c", "gzip " + file] // expect: own-swift-shell
    task.launch()
    system("rm -rf /tmp/\(file).bak") // expect: own-swift-shell
}
