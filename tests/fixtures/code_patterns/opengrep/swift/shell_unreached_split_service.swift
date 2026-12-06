// Sample for sf-swift-shell across files, the helper that shell_unreached_split_controller.swift
// hands the request's folder name to. Opengrep 2.0.0 does not follow Swift into another file
// (server run of 2026-11-22), so nothing is expected here.
import Foundation

struct Archiver {
    func pack(folder: String) throws -> String {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/bin/sh")
        task.arguments = ["-c", "tar -czf backup.tgz " + folder]
        try task.run()
        return "packing"
    }
}
