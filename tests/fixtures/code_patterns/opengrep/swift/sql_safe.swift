// Sample for sf-swift-sql: must not be caught. Values sent apart from the text (\(bind:),
// GRDB's arguments and literal:, PostgresNIO's own interpolation), a number read out first, a
// column picked from the app's own list, and Fluent's query builder.
import Fluent
import GRDB
import PostgresNIO
import SQLKit
import Vapor

let columns = ["name", "email", "created_at"]

func routes(_ app: Application, pool: DatabasePool) throws {
    app.get("users") { req async throws -> [User] in
        let name = req.query["name"] ?? ""
        let sql = req.db as! SQLDatabase
        return try await sql.raw("SELECT * FROM users WHERE name = \(bind: name)").all(decoding: User.self)
    }

    app.get("users", ":id") { req async throws -> [User] in
        let id = req.parameters.get("id", as: Int.self) ?? 0
        let sql = req.db as! SQLDatabase
        return try await sql.raw("SELECT * FROM users WHERE id = \(unsafeRaw: String(id))").all(decoding: User.self)
    }

    app.get("sorted") { req async throws -> [User] in
        let sort = req.query["sort"] ?? "name"
        guard columns.contains(sort) else { throw Abort(.badRequest) }
        let sql = req.db as! SQLDatabase
        return try await sql.raw("SELECT * FROM users ORDER BY \(unsafeRaw: sort)").all(decoding: User.self)
    }

    app.get("items") { req async throws -> Int in
        let name = req.query["name"] ?? ""
        let rows = try await pool.read { db in
            try Row.fetchAll(db, sql: "SELECT * FROM items WHERE name = ?", arguments: [name])
        }
        try await pool.write { db in
            try db.execute(literal: "UPDATE items SET seen = 1 WHERE name = \(name)")
        }
        return rows.count
    }

    app.post("notes") { req async throws -> HTTPStatus in
        let note = try req.content.decode(NoteInput.self)
        let conn = try await req.application.postgres.connection()
        _ = try await conn.query("INSERT INTO notes (body) VALUES (\(note.body))", logger: req.logger)
        return .created
    }

    app.get("posts") { req async throws -> [Post] in
        let title = req.query["title"] ?? ""
        return try await Post.query(on: req.db).filter(\.$title == title).all()
    }
}
