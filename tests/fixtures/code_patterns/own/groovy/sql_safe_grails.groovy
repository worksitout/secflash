// Sample for own-groovy-sql: must not be caught. GStrings handed straight to groovy.sql.Sql and
// to HQL (their values are bound), named parameters, and a table name of the app's own.
package shop

import groovy.sql.Sql

class SearchController {
    def dataSource

    def users() {
        def sql = new Sql(dataSource)
        def rows = sql.rows("SELECT * FROM users WHERE name = ${params.name}")
        def one = sql.firstRow("SELECT * FROM users WHERE id = ?", [params.id])
        render(view: "users", model: [rows: rows, one: one])
    }

    def books() {
        def books = Book.executeQuery("from Book b where b.title like :q", [q: "%${params.q}%"])
        render(view: "books", model: [books: books])
    }

    def count(String table) {
        def sql = new Sql(dataSource)
        sql.firstRow("SELECT count(*) FROM " + table)
    }
}
