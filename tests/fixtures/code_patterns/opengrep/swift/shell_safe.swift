// Sample for sf-swift-shell: must not be caught. Arguments handed to a fixed program with no
// shell, a number read out first, a tool picked from the app's own list, and a fixed command.
import Foundation
import Vapor

let tools = ["/usr/bin/uptime", "/usr/bin/whoami"]

func routes(_ app: Application) throws {
    app.get("ping") { req -> String in
        let host = req.query["host"] ?? "localhost"
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/sbin/ping")
        task.arguments = ["-c", "1", host]
        try task.run()
        return "started"
    }

    app.get("wait") { req -> String in
        let seconds = Int(req.query["seconds"] ?? "1") ?? 1
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/bin/sh")
        task.arguments = ["-c", "sleep \(seconds)"]
        try task.run()
        return "ok"
    }

    app.get("tool") { req -> String in
        let tool = req.query["tool"] ?? ""
        guard tools.contains(tool) else { throw Abort(.badRequest) }
        let task = Process()
        task.executableURL = URL(fileURLWithPath: tool)
        try task.run()
        return "ran"
    }

    app.get("log") { req -> String in
        let path = req.query["path"] ?? "."
        let git = Process.launchedProcess(launchPath: "/usr/bin/git", arguments: ["-c", "color.ui=never", "log", "--", path])
        git.waitUntilExit()
        return "ok"
    }

    app.get("disk") { req -> String in
        system("df -h")
        return "ok"
    }
}
