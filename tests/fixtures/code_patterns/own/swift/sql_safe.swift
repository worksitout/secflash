// Sample for own-swift-sql: must not be caught. Values bound (\(bind:), GRDB's arguments and
// literal:), a column checked against the app's own list, a number, and the model's own table.
import GRDB
import SQLKit
import Vapor

let columns = ["name", "email"]

func routes(_ app: Application, pool: DatabasePool) throws {
    app.get("users") { req async throws -> [SQLRow] in
        let name = req.query["name"] ?? ""
        let sort = req.query["sort"] ?? "name"
        guard columns.contains(sort) else { throw Abort(.badRequest) }
        let id = req.parameters.get("id", as: Int.self) ?? 0
        let sql = req.db as! SQLDatabase
        _ = try await sql.raw("SELECT * FROM users WHERE name = \(bind: name) ORDER BY \(unsafeRaw: sort)").all()
        _ = try await sql.raw("SELECT * FROM users WHERE id = \(unsafeRaw: String(id))").all()
        try await pool.write { db in
            try db.execute(sql: "UPDATE users SET seen = 1 WHERE name = ?", arguments: [name])
            try db.execute(literal: "UPDATE users SET seen = 1 WHERE name = \(name)")
        }
        return try await sql.raw("SELECT count(*) FROM \(unsafeRaw: User.schema)").all()
    }
}
