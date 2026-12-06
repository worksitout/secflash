// Sample for sf-scala-sql (Akka HTTP, Pekko HTTP, Scalatra, Scala 3 syntax): must be caught on
// the marked lines. What a directive hands to its block, Scalatra's params, braceless code.
package routes

import java.sql.Connection

import akka.http.scaladsl.server.Directives._
import anorm._
import org.scalatra._

class OrderRoutes(conn: Connection) {
  val route =
    path("orders") {
      parameter("ref") { ref =>
        conn.prepareStatement(s"SELECT * FROM orders WHERE ref = '$ref'").executeQuery() // expect: sf-scala-sql
        complete("ok")
      }
    } ~
      path("notes") {
        entity(as[String]) { body =>
          conn.createStatement().executeUpdate("INSERT INTO notes VALUES ('" + body + "')") // expect: sf-scala-sql
          complete("saved")
        }
      }
}

class Shop(conn: Connection) extends ScalatraServlet {
  get("/find")(find())

  def find() = {
    val who = params("who")
    conn.createStatement().executeQuery(s"SELECT * FROM users WHERE name = '$who'") // expect: sf-scala-sql
  }
}

object Reports:
  def byMonth(request: play.api.mvc.Request[?])(using c: Connection) =
    val month = request.getQueryString("month").getOrElse("")
    SQL(s"SELECT * FROM reports WHERE month = '$month'").as(SqlParser.str("name").*) // expect: sf-scala-sql
