// Sample for own-groovy-sql and own-groovy-sql-built (Grails, groovy.sql.Sql): must be caught on
// the marked lines. SQL and HQL text joined with a request parameter, and with a value.
package shop

import groovy.sql.Sql

class SearchController {
    def dataSource

    def users() {
        def sql = new Sql(dataSource)
        def rows = sql.rows("SELECT * FROM users WHERE name = '" + params.name + "'") // expect: own-groovy-sql
        render(view: "users", model: [rows: rows])
    }

    def books() {
        String hql = "from Book b where b.title like '%${params.q}%'"
        def books = Book.executeQuery(hql) // expect: own-groovy-sql
        render(view: "books", model: [books: books])
    }
}

class ReportService {
    def dataSource

    def totals(String region) {
        def sql = new Sql(dataSource)
        sql.firstRow("SELECT sum(total) FROM orders WHERE region = '${region}'".toString()) // expect: own-groovy-sql-built
    }
}
