// Sample for own-swift-shell: must not be caught. Arguments handed to a fixed program with no
// shell, a number in a shell line, and fixed commands.
import Foundation

func ping(host: String) throws {
    let task = Process()
    task.executableURL = URL(fileURLWithPath: "/sbin/ping")
    task.arguments = ["-c", "1", host]
    try task.run()
}

func wait(seconds: String) throws {
    let n = Int(seconds) ?? 1
    let task = Process()
    task.executableURL = URL(fileURLWithPath: "/bin/sh")
    task.arguments = ["-c", "sleep \(n)"]
    try task.run()
    system("df -h")
}
