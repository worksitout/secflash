// Sample for sf-swift-shell across files (Vapor): the request is read here and handed to a
// helper in shell_unreached_split_service.swift, which runs it in a shell.
import Vapor

struct BackupController: RouteCollection {
    func boot(routes: RoutesBuilder) throws {
        routes.post("backup", use: backup)
    }

    func backup(req: Request) async throws -> String {
        let folder = req.query["folder"] ?? "data"
        return try Archiver().pack(folder: folder)
    }
}
