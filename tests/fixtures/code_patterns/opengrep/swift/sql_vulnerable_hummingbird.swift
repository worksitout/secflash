// Sample for sf-swift-sql (Hummingbird, GRDB, SQLite): must be caught on the marked lines. A
// query's text built from the request and handed to GRDB's sql: and to sqlite3_exec.
import GRDB
import Hummingbird
import SQLite3

func addRoutes(router: Router<BasicRequestContext>, pool: DatabasePool, handle: OpaquePointer?) {
    router.get("/items") { request, context -> String in
        let name = request.uri.queryParameters["name"].map(String.init) ?? ""
        let rows = try await pool.read { db in
            try Row.fetchAll(db, sql: "SELECT * FROM items WHERE name = '\(name)'") // expect: sf-swift-sql
        }
        return "\(rows.count)"
    }

    router.delete("/items/:id") { request, context -> String in
        let id = context.parameters.get("id") ?? ""
        try await pool.write { db in
            try db.execute(sql: "DELETE FROM items WHERE id = " + id) // expect: sf-swift-sql
        }
        return "ok"
    }

    router.post("/log") { request, context -> String in
        let line = request.uri.query ?? ""
        let query = "INSERT INTO log (line) VALUES ('\(line)')"
        sqlite3_exec(handle, query, nil, nil, nil) // expect: sf-swift-sql
        return "ok"
    }
}
