// Sample for sf-kt-sql: a Ktor route's parameters and body reach SQL text. Each marked line must
// be caught.
package shop.routes

import io.ktor.server.application.call
import io.ktor.server.request.receiveText
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import java.sql.Connection
import org.jetbrains.exposed.sql.transactions.transaction

fun Route.stockRoutes(connection: Connection) {
    get("/stock/{sku}") {
        val sku = call.parameters["sku"]
        val rs = connection.createStatement().executeQuery("SELECT level FROM stock WHERE sku = '$sku'") // expect: sf-kt-sql
        call.respondText(if (rs.next()) "in stock" else "out")
    }
    get("/stock") {
        val region = call.request.queryParameters["region"] ?: ""
        transaction {
            exec("DELETE FROM reservations WHERE region = '" + region + "'") // expect: sf-kt-sql
        }
        call.respondText("ok")
    }
    post("/notes") {
        val body = call.receiveText()
        connection.createStatement().executeUpdate("INSERT INTO notes (text) VALUES ('$body')") // expect: sf-kt-sql
        call.respondText("saved")
    }
}
