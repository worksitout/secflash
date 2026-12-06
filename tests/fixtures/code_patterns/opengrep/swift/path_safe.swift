// Sample for sf-swift-path: must not be caught. Only the last part of the name kept, a file
// picked from the app's own list, a number in the name, and a fixed file.
import Foundation
import Vapor

let reports = ["daily.csv", "weekly.csv"]

func routes(_ app: Application) throws {
    app.get("files", ":name") { req -> Response in
        let raw = req.parameters.get("name") ?? ""
        let name = URL(fileURLWithPath: raw).lastPathComponent
        return req.fileio.streamFile(at: app.directory.publicDirectory + name)
    }

    app.get("report") { req -> Response in
        let report = req.query["report"] ?? ""
        guard reports.contains(report) else { throw Abort(.notFound) }
        return req.fileio.streamFile(at: "/var/reports/" + report)
    }

    app.get("page") { req -> String in
        let page = req.query[Int.self, at: "page"] ?? 1
        let data = FileManager.default.contents(atPath: "/var/pages/\(page).html")
        return String(decoding: data ?? Data(), as: UTF8.self)
    }

    app.get("terms") { req -> Response in
        return req.fileio.streamFile(at: "/var/www/terms.html")
    }
}
