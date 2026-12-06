// Sample for own-swift-sql and own-swift-sql-built (Vapor, SQLKit, Fluent, GRDB): must be caught
// on the marked lines. Request data written into SQL as it is, and text with a value pasted in.
import Fluent
import GRDB
import SQLKit
import Vapor

func routes(_ app: Application) throws {
    app.get("users") { req async throws -> [User] in
        let sort = req.query["sort"] ?? "name"
        let sql = req.db as! SQLDatabase
        return try await sql.raw("SELECT * FROM users ORDER BY \(unsafeRaw: sort)").all(decoding: User.self) // expect: own-swift-sql
    }

    app.get("posts") { req async throws -> [Post] in
        let order = req.headers.first(name: "X-Order") ?? "id"
        return try await Post.query(on: req.db).sort(.sql(unsafeRaw: order)).all() // expect: own-swift-sql
    }
}

struct Report {
    func rows(db: SQLDatabase, table: String, filter: String) async throws -> [SQLRow] {
        try await db.raw("SELECT * FROM \(unsafeRaw: table) WHERE \(unsafeRaw: filter)").all() // expect: own-swift-sql-built
    }

    func forget(pool: DatabasePool, name: String) throws {
        let query = "DELETE FROM people WHERE name = '\(name)'"
        try pool.write { db in
            try db.execute(sql: query) // expect: own-swift-sql-built
        }
    }
}
