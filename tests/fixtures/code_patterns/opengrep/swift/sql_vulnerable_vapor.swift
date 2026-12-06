// Sample for sf-swift-sql (Vapor, SQLKit, Fluent, PostgresNIO): must be caught on the marked
// lines. Text joined into the query, a simple query of text, and Fluent's SQL sort. (A value
// written in with \(unsafeRaw:) carries no data in Opengrep 2.0.0: own_swift.py reads that.)
import Fluent
import PostgresNIO
import SQLKit
import Vapor

func routes(_ app: Application) throws {
    app.get("search", ":term") { req async throws -> [User] in
        let term = req.parameters.get("term") ?? ""
        let text = "SELECT * FROM users WHERE name LIKE '%" + term + "%'"
        let sql = req.db as! SQLDatabase
        return try await sql.raw(SQLQueryString(text)).all(decoding: User.self) // expect: sf-swift-sql
    }

    app.post("notes") { req async throws -> HTTPStatus in
        let note = try req.content.decode(NoteInput.self)
        let conn = try await req.application.postgres.connection()
        _ = try await conn.simpleQuery("INSERT INTO notes (body) VALUES ('\(note.body)')") // expect: sf-swift-sql
        return .created
    }

    app.get("posts") { req async throws -> [Post] in
        let order = req.headers.first(name: "X-Order") ?? "id"
        return try await Post.query(on: req.db).sort(.sql(unsafeRaw: order)).all() // expect: sf-swift-sql
    }
}
