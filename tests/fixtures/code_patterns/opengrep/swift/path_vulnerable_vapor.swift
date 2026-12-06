// Sample for sf-swift-path (Vapor, Foundation): must be caught on the marked lines. A file name
// from the request joined to a folder and read, streamed, written and removed.
import Foundation
import Vapor

func routes(_ app: Application) throws {
    app.get("files", ":name") { req -> Response in
        let name = req.parameters.get("name") ?? ""
        let path = app.directory.publicDirectory + "uploads/" + name
        return req.fileio.streamFile(at: path) // expect: sf-swift-path
    }

    app.get("read") { req -> String in
        let file = req.query["file"] ?? ""
        let data = FileManager.default.contents(atPath: "/var/data/\(file)") // expect: sf-swift-path
        return String(decoding: data ?? Data(), as: UTF8.self)
    }

    app.post("save") { req -> String in
        let upload = try req.content.decode(SaveInput.self)
        try upload.text.write(toFile: "/var/notes/" + upload.name, atomically: true, encoding: .utf8) // expect: sf-swift-path
        return "saved"
    }

    app.delete("files") { req -> String in
        let name = req.query["name"] ?? ""
        try FileManager.default.removeItem(atPath: "/tmp/cache/" + name) // expect: sf-swift-path
        return "gone"
    }
}
